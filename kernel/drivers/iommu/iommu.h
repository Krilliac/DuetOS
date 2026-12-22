#pragma once

#include "util/result.h"
#include "util/types.h"

#if defined(DUETOS_HOST_TEST)
#include "drivers/pci/pci_dma_alias.h"
#endif

/*
 * DuetOS — vendor-neutral IOMMU facade.
 *
 * Both Intel VT-d and AMD-Vi expose the same conceptual surface
 * (parse the firmware table -> decode capability registers -> build
 * page tables -> enable translation), but the concrete register
 * layouts and ACPI tables differ. This module is the thin
 * dispatcher that boot_bringup calls; vendor-specific work lives
 * in drivers/iommu/{vtd,vtd_paging,amdvi,dmar,ivrs}.{h,cpp}.
 *
 * Runtime policy modes (wired via kernel cmdline `iommu=off|passthrough|strict`
 * and `hw-safe=1` before IommuInit / IommuEnableAtBoot):
 *   - Strict      : default; enable hardware translation with shared identity
 *                   plus RMRR/IVMD/GOP unity maps and per-device isolation
 *                   domains for opting-in drivers.
 *   - Passthrough : prefer native hardware passthrough (VT-d ECAP.PT TT=0x2 or
 *                   AMD-Vi DTE Mode=0); fall back cleanly to full 512 GiB
 *                   identity + unity mappings when hardware lacks PT support.
 *   - Off         : skip enabling IOMMU translation at boot.
 *
 * Context: kernel. IommuInit runs after AcpiInit() (depends on the
 * RSDP cache). Critical unity regions (UEFI GOP linear framebuffer,
 * xHCI BIOS handoff buffers) may be registered before IommuInit().
 */

namespace duetos::mm
{
struct DmaIommuOps;
} // namespace duetos::mm

namespace duetos::drivers::iommu
{

enum class IommuVendor : u8
{
    None,
    Intel,
    Amd,
    Both, // observed both DMAR + IVRS — unusual but spec-permitted
};

enum class IommuPolicyMode : u8
{
    Strict = 0,
    Passthrough = 1,
    Off = 2,
};

inline constexpr u32 kMaxCriticalUnityRegions = 32u;
inline constexpr u32 kMaxMergeUnityInputs = 64u;
inline constexpr u32 kUnityTagMaxBytes = 32u;
inline constexpr u16 kUnitySegmentAll = 0xFFFFu;
inline constexpr u64 kUnityPageBytes = 4096ULL;
inline constexpr u64 kIdentityWindow512GiB = 512ULL << 30;
inline constexpr u64 kIommuMaxPhys52 = 1ULL << 52;

// Unified per-device DMA isolation domain constants and permission flags.
inline constexpr u16 kIommuPassthroughDomainId = 1u;
inline constexpr u32 kIommuMaxDeviceDomains = 64u;
inline constexpr u32 kIommuPermRead = 1u << 0;
inline constexpr u32 kIommuPermWrite = 1u << 1;
inline constexpr u32 kIommuPermReadWrite = kIommuPermRead | kIommuPermWrite;

/// Teardown policy when an isolated per-device DMA domain is destroyed.
enum class IommuDetachMode : u8
{
    FailClosed = 0,     // Mark device CTE/DTE not-present so stray DMA faults immediately
    RestoreDefault = 1, // Re-attach device CTE/DTE to the boot default domain
};

/// Read-only snapshot of an active unified per-device DMA domain.
struct IommuDomainInfo
{
    bool active = false;
    bool passthrough = false;
    IommuVendor vendor = IommuVendor::None;
    u16 domain_id = 0;
    u16 backend_domain_id = 0;
    u16 pci_segment = 0;
    u16 bdf = 0;
    u32 unity_region_count = 0;
    u32 mapped_page_count = 0;
};

/// Vendor-neutral interrupt delivery mode for Interrupt Remapping entries.
enum class IommuIntrDeliveryMode : u8
{
    Fixed = 0u,
    LowestPriority = 1u,
    Smi = 2u,
    Nmi = 4u,
    Init = 5u,
    ExtInt = 7u,
};

/// Request parameters for allocating a vendor-neutral Interrupt Remapping entry.
struct IommuIntrRemapRequest
{
    u16 pci_segment = 0;
    u16 source_id = 0;    // PCI BDF or IOAPIC/HPET Source ID
    u8 vector = 0;        // Target CPU IDT vector
    u32 dest_apic_id = 0; // Target xAPIC (8-bit) or x2APIC (32-bit) destination ID
    IommuIntrDeliveryMode delivery_mode = IommuIntrDeliveryMode::Fixed;
    bool level_trigger = false;
    bool logical_dest = false;
    bool redir_hint = false;
    bool is_ioapic = false;
    bool active_low = false; // IOAPIC pin polarity when is_ioapic == true
    bool masked = false;     // IOAPIC mask bit when is_ioapic == true
    u8 source_qualifier = 0; // VT-d SQ (0 = verify all 16 bits of SID)
};

/// Allocated Interrupt Remapping entry handle plus encoded MSI / IOAPIC payloads.
struct IommuIntrRemapHandle
{
    IommuVendor vendor = IommuVendor::None;
    u16 handle = 0;      // VT-d IRTE index or AMD-Vi per-device IRT index
    u16 source_id = 0;   // Bound PCI/IOAPIC source ID
    u32 msi_addr_lo = 0; // Encoded MSI address low 32 bits
    u32 msi_addr_hi = 0; // Encoded MSI address high 32 bits (0 for remappable/LAPIC)
    u32 msi_data = 0;    // Encoded MSI data payload
    u64 ioapic_rte = 0;  // Encoded 64-bit IOAPIC RTE when is_ioapic == true
    bool x2apic = false;
};

/// Read-only boot-time Interrupt Remapping capability probe summary.
struct IommuIntrRemapProbeSummary
{
    IommuVendor vendor = IommuVendor::None;
    bool probed = false;
    bool supported = false;
    bool x2apic_supported = false;
    bool ga_16b_supported = false;
    u32 unit_count = 0;
    u32 ir_ready_units = 0;
    u32 special_device_count = 0;
};

/// Registered critical firmware/hardware unity region (e.g., UEFI GOP linear
/// framebuffer, xHCI BIOS handoff buffers) that MUST remain identity-mapped
/// across both default and per-device isolated DMA domains.
struct IommuUnityRegion
{
    u64 phys_start = 0; // 4 KiB-aligned inclusive start
    u64 phys_end = 0;   // 4 KiB-aligned exclusive end
    u16 segment = kUnitySegmentAll;
    u16 devid_start = 0x0000u;
    u16 devid_end = 0xFFFFu;
    bool read = true;
    bool write = true;
    bool global = true;
    char tag[kUnityTagMaxBytes] = {};
};

/// Compact page-aligned unity-mapping span used by VT-d RMRR, AMD-Vi IVMD,
/// critical GOP/xHCI registrations, and per-device isolation domain builders.
struct UnityRange
{
    u64 phys_start = 0; // 4 KiB-aligned inclusive start
    u64 phys_end = 0;   // 4 KiB-aligned exclusive end
    u16 segment = kUnitySegmentAll;
    u16 devid_start = 0x0000u;
    u16 devid_end = 0xFFFFu;
    bool read = true;
    bool write = true;
    bool global = true;
};

/// Minimal page-table memory callback interface shared by VT-d and AMD-Vi
/// paging builders so the exact production page-table code runs identically
/// against kernel physical frames and deterministic host-test frame pools.
struct PageTableMemOps
{
    u64 (*alloc_frame)(void* ctx) = nullptr;
    void (*free_frame)(void* ctx, u64 phys) = nullptr;
    void* (*phys_to_virt)(void* ctx, u64 phys) = nullptr;
    void* ctx = nullptr;
};

/// Normalize `[phys_base, phys_base + bytes)` to 4 KiB page-aligned
/// `[aligned_start, aligned_end)` with 64-bit overflow and physical-width
/// checks. Returns false if `bytes == 0`, if arithmetic overflows, or if
/// `aligned_end` exceeds `1ULL << max_phys_bits`.
[[nodiscard]] inline constexpr bool NormalizeUnityBounds(u64 phys_base, u64 bytes, u64* out_start, u64* out_end,
                                                         u8 max_phys_bits = 52u) noexcept
{
    if (bytes == 0ULL || out_start == nullptr || out_end == nullptr)
        return false;
    if (phys_base > (~0ULL - bytes))
        return false;

    const u64 raw_end = phys_base + bytes;
    const u64 aligned_start = phys_base & ~(kUnityPageBytes - 1ULL);
    if (raw_end > (~0ULL - (kUnityPageBytes - 1ULL)))
        return false;
    const u64 aligned_end = (raw_end + (kUnityPageBytes - 1ULL)) & ~(kUnityPageBytes - 1ULL);

    const u8 bits = (max_phys_bits == 0u || max_phys_bits > 52u) ? static_cast<u8>(52u) : max_phys_bits;
    const u64 max_phys = 1ULL << bits;
    if (aligned_start >= max_phys || aligned_end > max_phys || aligned_end <= aligned_start)
        return false;

    *out_start = aligned_start;
    *out_end = aligned_end;
    return true;
}

/// True if `range` applies to PCI device `(segment, devid)`.
[[nodiscard]] inline constexpr bool UnityRangeMatchesDevice(const UnityRange& range, u16 segment, u16 devid) noexcept
{
    if (range.phys_end <= range.phys_start)
        return false;
    if (range.global)
        return true;
    if (range.segment != kUnitySegmentAll && range.segment != segment)
        return false;
    return devid >= range.devid_start && devid <= range.devid_end;
}

/// Sort and coalesce overlapping or adjacent unity ranges into `out[0..out_capacity)`.
/// Invalid or overflowing entries are dropped. Merged entries union `read`, `write`,
/// and `global` flags. Returns the number of merged non-overlapping ranges written.
[[nodiscard]] inline u32 MergeUnityRegions(const UnityRange* in, u32 in_count, UnityRange* out,
                                           u32 out_capacity) noexcept
{
    if (in == nullptr || in_count == 0u || out == nullptr || out_capacity == 0u)
        return 0u;

    UnityRange scratch[kMaxMergeUnityInputs]{};
    u32 valid_count = 0u;
    for (u32 i = 0u; i < in_count && valid_count < kMaxMergeUnityInputs; ++i)
    {
        if (in[i].phys_end <= in[i].phys_start)
            continue;
        u64 s = 0ULL;
        u64 e = 0ULL;
        if (!NormalizeUnityBounds(in[i].phys_start, in[i].phys_end - in[i].phys_start, &s, &e))
            continue;

        UnityRange norm = in[i];
        norm.phys_start = s;
        norm.phys_end = e;
        scratch[valid_count++] = norm;
    }

    if (valid_count == 0u)
        return 0u;

    // Insertion sort by (phys_start, phys_end).
    for (u32 i = 1u; i < valid_count; ++i)
    {
        const UnityRange key = scratch[i];
        u32 j = i;
        while (j > 0u && (scratch[j - 1u].phys_start > key.phys_start ||
                          (scratch[j - 1u].phys_start == key.phys_start && scratch[j - 1u].phys_end > key.phys_end)))
        {
            scratch[j] = scratch[j - 1u];
            --j;
        }
        scratch[j] = key;
    }

    u32 out_count = 0u;
    for (u32 i = 0u; i < valid_count; ++i)
    {
        if (out_count > 0u && scratch[i].phys_start <= out[out_count - 1u].phys_end)
        {
            UnityRange& prev = out[out_count - 1u];
            if (scratch[i].phys_end > prev.phys_end)
                prev.phys_end = scratch[i].phys_end;
            prev.read = prev.read || scratch[i].read;
            prev.write = prev.write || scratch[i].write;
            prev.global = prev.global || scratch[i].global;
        }
        else if (out_count < out_capacity)
        {
            out[out_count++] = scratch[i];
        }
        else
        {
            break;
        }
    }
    return out_count;
}

/// Filter `in[0..in_count)` to entries matching `(segment, devid)` and coalesce
/// them into `out[0..out_capacity)`.
[[nodiscard]] inline u32 FilterAndMergeUnityRegionsForDevice(const UnityRange* in, u32 in_count, u16 segment, u16 devid,
                                                             UnityRange* out, u32 out_capacity) noexcept
{
    if (in == nullptr || in_count == 0u || out == nullptr || out_capacity == 0u)
        return 0u;

    UnityRange matched[kMaxMergeUnityInputs]{};
    u32 matched_count = 0u;
    for (u32 i = 0u; i < in_count && matched_count < kMaxMergeUnityInputs; ++i)
    {
        if (UnityRangeMatchesDevice(in[i], segment, devid))
            matched[matched_count++] = in[i];
    }
    return MergeUnityRegions(matched, matched_count, out, out_capacity);
}

/// True if `[phys_start, phys_end)` overlaps any unity region in `regions[0..count)`.
[[nodiscard]] inline constexpr bool UnityRegionsOverlapSpan(const UnityRange* regions, u32 count, u64 phys_start,
                                                            u64 phys_end) noexcept
{
    if (regions == nullptr || count == 0u || phys_end <= phys_start)
        return false;
    for (u32 i = 0u; i < count; ++i)
    {
        if (regions[i].phys_end <= regions[i].phys_start)
            continue;
        if (phys_start < regions[i].phys_end && phys_end > regions[i].phys_start)
            return true;
    }
    return false;
}

/// Configure the runtime IOMMU policy mode (`Strict`, `Passthrough`, `Off`).
/// Intended to be called by early boot cmdline parsing (`iommu=off|passthrough|strict`,
/// `hw-safe=1`) before `IommuInit()` / `IommuEnableAtBoot()`.
void IommuSetPolicyMode(IommuPolicyMode mode);

/// Read the active runtime IOMMU policy mode (defaults to `Strict`).
IommuPolicyMode IommuGetPolicyMode();

/// Stable lowercase policy name (`"strict"`, `"passthrough"`, `"off"`).
const char* IommuPolicyModeName(IommuPolicyMode mode);

/// Parse a policy value token (`"strict"`, `"passthrough"`, `"pt"`, `"off"`).
bool IommuParsePolicyMode(const char* text, IommuPolicyMode* out);

/// Register a critical physical aperture (e.g., UEFI GOP linear framebuffer or
/// xHCI BIOS handoff buffer) BEFORE `IommuInit` / `IommuEnableAtBoot` so it is
/// guaranteed identity-mapped (including apertures above 512 GiB).
/// Returns false on invalid/overflowing bounds or when the registry is full.
bool IommuRegisterCriticalUnityRegion(u64 phys_base, u64 bytes, const char* tag);

/// Number of registered critical unity regions.
u32 IommuCriticalUnityRegionCount();

/// Retrieve the i-th registered critical unity region, or nullptr if out of range.
const IommuUnityRegion* IommuCriticalUnityRegion(u32 index);

/// Copy registered critical unity regions into `out[0..out_capacity)` as `UnityRange`s.
u32 IommuCopyCriticalUnityRanges(UnityRange* out, u32 out_capacity);

/// Parse both vendors' ACPI tables + decode register MMIO + build
/// identity/passthrough/unity page tables. Run after AcpiInit. Always logs
/// which vendor(s) were found.
void IommuInit();

/// Which IOMMU vendor(s) the firmware advertised. Returns None on
/// machines without DMAR or IVRS (most QEMU defaults, VirtualBox).
IommuVendor IommuDetectedVendor();

/// True iff the kernel was built with DUETOS_IOMMU_ENABLE=1, the runtime
/// policy mode is not `Off`, AND at least one vendor reports an IOMMU.
bool IommuEnableEffective();

/// True iff IommuEnableAtBoot ran its vendor enable path and it returned
/// Ok: DMA translation is on. Unlike IommuEnableEffective (eligibility:
/// build flag + policy + firmware tables), this stays false when the
/// enable failed and boot continued without translation, so it is what
/// any "IOMMU active" status display must read.
bool IommuTranslationActive();

/// True iff the kernel was built with DUETOS_IOMMU_REQUIRE=1 —
/// when set, a failed IommuEnableAtBoot panics the kernel instead
/// of silently leaving translation off.
bool IommuRequireEffective();

/// Program every discovered IOMMU and flip translation on. Picks
/// the right vendor path based on what was discovered:
///   - Off policy: logs and returns Ok without enabling
///   - Intel: VtdProgramAndEnable
///   - AMD: AmdViProgramAndEnable
///   - Both: enables both
///   - None: no-op (returns Ok)
/// Under Strict, a default domain that is not unity-only refuses strict
/// isolation (see IommuApplyStrictDefaultDomainVerdict); with
/// DUETOS_IOMMU_REQUIRE that refusal is returned as BadState.
/// When `IommuIntrRemapRequested()` is true AND translation activation
/// succeeded, also invokes `IommuEnableIntrRemapAtBoot()`. Default boots
/// without `iommu=intremap` perform zero IRTA / GCMD.IRE writes.
::duetos::core::Result<void> IommuEnableAtBoot();

/// Strict-policy verdict on the confirmed default domain, applied by
/// IommuEnableAtBoot after translation is on. `unity_only` false (the default
/// domain still identity-maps RAM) refuses strict isolation: every later
/// IommuStrictIsolationActive() answers false and mm/dma stays bookkeeping.
/// Returns BadState in that case when `require` (DUETOS_IOMMU_REQUIRE) is set,
/// so the boot fails closed instead of running non-strict; Ok otherwise.
/// Boot-time, single caller (BSP, before drivers probe); exposed for host tests.
::duetos::core::Result<void> IommuApplyStrictDefaultDomainVerdict(bool unity_only, bool require);

/// True when IommuInit found no usable DMAR or IVRS and an ACPI root entry
/// could not be read: that entry may have been the table. An unreadable entry
/// next to a good table does not count, the IOMMU is then known.
bool IommuTableMaybeHidden();

/// Fail-closed verdict on firmware IOMMU tables: a DMAR or IVRS table that is
/// present but was refused (malformed, truncated, overflowed), or that may hide
/// behind an unreadable root entry, leaves the kernel with no usable remapping
/// unit. Returns BadState when `require` (DUETOS_IOMMU_REQUIRE) is set and any
/// of the three holds; Ok otherwise.
/// Boot-time, single caller (BSP); exposed for host tests.
::duetos::core::Result<void> IommuApplyFirmwareTableVerdict(bool require, bool dmar_rejected, bool ivrs_rejected,
                                                            bool maybe_hidden);

/// Configure whether live Interrupt Remapping (`iommu=intremap`) was
/// explicitly opted-in on the boot command line. Default is false.
void IommuSetIntrRemapRequested(bool requested);

/// True iff `iommu=intremap` opt-in was requested.
bool IommuIntrRemapRequested();

/// True iff live hardware Interrupt Remapping is active on at least one IOMMU.
bool IommuIntrRemapActive();

/// Activate live hardware Interrupt Remapping on the detected IOMMU vendor(s).
/// Requires `IommuIntrRemapRequested() == true` and policy != `Off`; fails
/// closed with `ErrorCode::Unsupported` and zero IRTA/GCMD.IRE writes when
/// hardware does not advertise IR support. Returns Ok with
/// `IommuIntrRemapActive() == false` when only partial coverage was reached
/// (AMD-Vi: some MADT IOAPIC has no IVRS entry or IRT); logs
/// `[iommu] intremap partial vendor=amd` in that case.
::duetos::core::Result<void> IommuEnableIntrRemapAtBoot();

class VtdIntrRemapTable;
class AmdViIntrRemapTable;
struct AmdViIommuInfo;
struct AmdViPagingState;

namespace vtd_paging
{
struct VtdPagingState;
} // namespace vtd_paging

namespace amdvi
{
struct AmdViDte;
} // namespace amdvi

/// Vendor-neutral isolated device page mapping/unmapping helpers for drivers
/// that have assigned a device into an isolated DMA domain. Preserves any
/// matching RMRR/IVMD/critical unity pages (fail-closed on overlap).
::duetos::core::Result<void> MapDevicePages(u16 bdf, u64 iova, u64 phys, u32 page_count, bool read = true,
                                            bool write = true);
::duetos::core::Result<void> UnmapDevicePages(u16 bdf, u64 iova, u32 page_count);

/// Create (or return existing) per-device DMA isolation domain for
/// `(pci_segment, bus:dev.func)`, routing cleanly to VT-d or AMD-Vi:
///   - `Off`         : fails closed with `Unsupported` (`*out_domain_id = 0`).
///   - `Passthrough` : preserves passthrough policy and returns
///                     `*out_domain_id = kIommuPassthroughDomainId` without
///                     switching the device CTE/DTE to an isolated SLPT.
///   - `Strict`      : pins all matching critical unity / RMRR / IVMD regions
///                     into a dedicated isolated domain BEFORE switching the
///                     device CTE/DTE, flushes context/DTE + IOTLB, and
///                     outputs the domain handle.
::duetos::core::Result<void> IommuCreateDeviceDomain(u16 pci_segment, u8 bus, u8 dev, u8 func, u16* out_domain_id);

/// Map a 4 KiB-aligned byte range `[iova, iova + size) -> [phys, phys + size)`
/// inside `domain_id` with `perm_flags` (`kIommuPermRead`, `kIommuPermWrite`).
/// Validates alignment, 64-bit overflow, and refuses overwriting pinned unity
/// / RMRR / IVMD ranges (`PermissionDenied`), then issues domain-scoped IOTLB
/// invalidation.
::duetos::core::Result<void> IommuMapDeviceRange(u16 domain_id, u64 iova, u64 phys, u64 size, u32 perm_flags);

/// Unmap a 4 KiB-aligned byte range `[iova, iova + size)` from `domain_id`.
/// Validates alignment and overflow, refuses unmapping pinned unity / RMRR /
/// IVMD ranges (`PermissionDenied`) before mutating any PTE, and issues
/// domain-scoped IOTLB invalidation.
::duetos::core::Result<void> IommuUnmapDeviceRange(u16 domain_id, u64 iova, u64 size);

/// Destroy an isolated per-device DMA domain: detaches the device CTE/DTE to
/// `detach_mode` (`FailClosed` or `RestoreDefault`), flushes context/DTE +
/// domain IOTLB, reclaims isolated page-table frames, and frees the slot.
::duetos::core::Result<void> IommuDestroyDeviceDomain(u16 domain_id,
                                                      IommuDetachMode detach_mode = IommuDetachMode::FailClosed);

/// Inspect metadata for an active unified device domain handle.
bool IommuGetDeviceDomainInfo(u16 domain_id, IommuDomainInfo* out_info);

/// Read-only Interrupt Remapping capability probe across discovered VT-d /
/// AMD-Vi units. Never writes hardware registers or fails boot when IR is
/// unsupported by virtual or physical chipsets.
[[nodiscard]] IommuIntrRemapProbeSummary IommuProbeIntrRemap();

/// Register active VT-d / AMD-Vi Interrupt Remapping table managers with the
/// unified facade so `IommuAllocIntrRemapEntry` / `IommuFreeIntrRemapEntry`
/// route to them cleanly.
void IommuAttachVtdIntrRemapTable(VtdIntrRemapTable* table);
bool IommuAttachAmdViIntrRemapTable(AmdViIntrRemapTable* table);
bool IommuDetachAmdViIntrRemapTable(u16 device_id);

/// Allocate and program an Interrupt Remapping entry through the active VT-d
/// or AMD-Vi table manager, returning encoded MSI / IOAPIC payloads.
::duetos::core::Result<IommuIntrRemapHandle> IommuAllocIntrRemapEntry(const IommuIntrRemapRequest& req);

/// Free a previously allocated Interrupt Remapping entry and issue any
/// attached hardware invalidation.
::duetos::core::Result<void> IommuFreeIntrRemapEntry(const IommuIntrRemapHandle& entry);

/// Maximum IOAPIC pins the VT-d RTE hook tracks (one IRTE each).
inline constexpr u32 kVtdMaxRemappedIoapicPins = 192u;

/// arch::IoApicRteRemapHook for VT-d interrupt remapping (installed by
/// VtdEnableIntrRemapAll (vtd.cpp) when every MADT IOAPIC has a DRHD device scope).
/// Decodes the compatibility RTE (vector, delivery mode, destination mode,
/// trigger, polarity, mask, xAPIC destination), programs one IRTE through
/// IommuAllocIntrRemapEntry with the IOAPIC's DRHD source-id (SVT = verify
/// all 16 bits), waits for its IEC invalidation, and returns the remappable
/// RTE (VT-d 5.1.5.1: format bit 48, handle[14:0] at 63:49, handle[15] at
/// bit 11). A pin routed again gets a fresh IRTE and its old one is freed.
/// Refuses (false, pin stays masked) for an IOAPIC no DRHD scope names, when
/// the pin table is full, or when IRTE programming / invalidation fails.
/// Lives here (not vtd.cpp) because it is built on the unified IRTE
/// allocator. Process context; lock order: g_vtd_ioapic_lock -> g_ir_lock.
bool VtdIoapicRteRemapHook(u8 ioapic_id, u32 pin, u64 compat_rte, u64* out_rte);

/// IRTE handle the hook bound to `(ioapic_id, pin)`; false when none.
bool VtdIoapicPinHandle(u8 ioapic_id, u32 pin, u16* handle_out);

#if defined(DUETOS_HOST_TEST)
void VtdIoapicHookResetForHostTest();
#endif

// ---------------------------------------------------------------------------
// DP-20: per-device DMA domains for drivers (through mm/dma), legacy identity
// for unconverted device classes, and DMA fault reporting.
// ---------------------------------------------------------------------------

/// The mm::DmaIommuOps table backed by IommuCreateDeviceDomain /
/// IommuMapDeviceRange (identity IOVA) / IommuUnmapDeviceRange /
/// IommuDestroyDeviceDomain(FailClosed), or nullptr unless
/// IommuStrictIsolationActive(): Passthrough, Off, no IOMMU and a failed
/// enable all leave mm/dma pure bookkeeping. boot_bringup hands the result
/// to mm::DmaSetIommuOps after IommuEnableAtBoot.
const ::duetos::mm::DmaIommuOps* IommuDmaOps();

/// True iff policy is Strict AND IommuEnableAtBoot turned translation on AND
/// the default domain was confirmed unity-only: per-device domains then
/// isolate for real. A Strict boot whose default domain still maps more than
/// the unity regions logs `strict isolation REFUSED` and answers false here.
bool IommuStrictIsolationActive();

/// DP-20 transition allow-list: PCI functions whose drivers are not yet
/// converted to per-device DMA domains and so are assigned the legacy 512 GiB
/// identity domain at boot. Owned here (not by the driver) because those
/// driver files belong to other work; each row is deleted when its driver
/// converts. Only functions a DuetOS driver can actually bind are listed, so a
/// device cannot earn all of memory just by reporting one of these classes:
///   0C/03/30  xHCI (drivers/usb/xhci*)   0C/03/40  USB4 NHI (usb4_pci)
///             (UHCI/OHCI/EHCI have no driver: they stay unity-only, where
///             firmware legacy-USB RMRRs still reach them)
///   03/xx/xx  display, vendors drivers/gpu binds: Intel 8086, AMD 1002,
///             NVIDIA 10DE, VMware SVGA 15AD, virtio-gpu 1AF4 (QEMU std-VGA
///             1234 is not a DMA master)
///   02/80/xx  Wi-Fi, vendors drivers/net binds: Intel 8086 (iwlwifi),
///             Realtek 10EC (rtl88xx/rtw89), MediaTek 14C3 (mt76),
///             Broadcom 14E4 (bcm43xx)
/// GAP: keyed on the IDs the device itself reports, not on a driver having
/// bound it; a hostile device presenting an allow-listed vendor/class pair
/// still gets the identity domain — revisit when the xHCI / GPU / Wi-Fi
/// drivers attach through mm::DmaDeviceAttach and this table is deleted.
[[nodiscard]] inline constexpr bool IommuLegacyIdentityCandidate(u16 vendor_id, u8 class_code, u8 subclass,
                                                                 u8 prog_if) noexcept
{
    if (class_code == 0x0Cu && subclass == 0x03u)
        return prog_if == 0x30u || prog_if == 0x40u;
    if (class_code == 0x03u)
    {
        return vendor_id == 0x8086u || vendor_id == 0x1002u || vendor_id == 0x10DEu || vendor_id == 0x15ADu ||
               vendor_id == 0x1AF4u;
    }
    if (class_code == 0x02u && subclass == 0x80u)
        return vendor_id == 0x8086u || vendor_id == 0x10ECu || vendor_id == 0x14C3u || vendor_id == 0x14E4u;
    return false;
}

/// True iff every firmware-listed IOMMU unit for the active vendor(s) could be
/// mapped and registered. Under Strict policy or DUETOS_IOMMU_REQUIRE, a
/// non-zero `skipped_units` refuses IOMMU enable fail-closed (db:s13:02).
::duetos::core::Result<void> IommuApplyUnitCoverageVerdict(IommuPolicyMode policy, bool require, u32 skipped_units);

/// Number of firmware-listed VT-d DRHD units that could not be registered
/// (null/zero base, MapMmio failure, or kMaxIommus overflow).
u32 VtdSkippedUnitCount();

/// Number of firmware-listed AMD-Vi IVHD units that could not be registered
/// (null/zero base, MapMmio failure, or distinct-unit kMaxAmdViIommus overflow).
u32 AmdViSkippedUnitCount();

/// Invalidate the cached Interrupt Remapping Table for `device_id` on every
/// enabled AMD-Vi unit, returning the first failure rather than discarding it
/// (db:s13:00).
::duetos::core::Result<void> AmdViFlushAllInterruptTablesChecked(u16 device_id, bool wait_hw_ready = true);

/// Strict + translation active only: walk PCI config space. Since db:s13:01,
/// self-reported PCI class codes never auto-grant the 512 GiB legacy identity
/// domain at boot; this returns 0 and drivers that still need legacy identity
/// must explicitly opt in after binding via IommuRequestLegacyIdentity.
u32 IommuAssignLegacyIdentityDevices();

namespace detail
{
[[nodiscard]] inline constexpr bool StrEq(const char* a, const char* b) noexcept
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
    return *a == *b;
}
} // namespace detail

/// True iff trusted kernel driver `driver_tag` is allow-listed to request the
/// legacy 512 GiB identity domain for a PCI function reporting the given
/// (vendor_id, class_code, subclass, prog_if) tuple (db:s13:01). Prevents both
/// unbound class spoofing and mismatched/converted drivers from requesting
/// legacy identity.
[[nodiscard]] inline constexpr bool IommuLegacyIdentityDriverAllowed(const char* driver_tag, u16 vendor_id,
                                                                     u8 class_code, u8 subclass, u8 prog_if) noexcept
{
    if (!IommuLegacyIdentityCandidate(vendor_id, class_code, subclass, prog_if))
        return false;
    if (class_code == 0x0Cu && subclass == 0x03u && prog_if == 0x30u)
        return detail::StrEq(driver_tag, "xhci");
    if (class_code == 0x0Cu && subclass == 0x03u && prog_if == 0x40u)
        return detail::StrEq(driver_tag, "usb4-nhi");
    if (class_code == 0x03u)
    {
        return (vendor_id == 0x8086u && detail::StrEq(driver_tag, "intel-gpu")) ||
               (vendor_id == 0x1002u && detail::StrEq(driver_tag, "amd-gpu")) ||
               (vendor_id == 0x10DEu && detail::StrEq(driver_tag, "nvidia-gpu")) ||
               (vendor_id == 0x15ADu && detail::StrEq(driver_tag, "svga")) ||
               (vendor_id == 0x1AF4u && detail::StrEq(driver_tag, "virtio-gpu"));
    }
    if (class_code == 0x02u && subclass == 0x80u)
    {
        return (vendor_id == 0x8086u && detail::StrEq(driver_tag, "iwlwifi")) ||
               (vendor_id == 0x10ECu && (detail::StrEq(driver_tag, "rtl88xx") || detail::StrEq(driver_tag, "rtw89"))) ||
               (vendor_id == 0x14C3u && detail::StrEq(driver_tag, "mt76")) ||
               (vendor_id == 0x14E4u && detail::StrEq(driver_tag, "bcm43xx"));
    }
    return false;
}

/// Trusted-driver opt-in for the legacy 512 GiB identity domain under Strict
/// mode (db:s13:01). No-op returning Ok when strict isolation is not active.
/// Under strict isolation, validates `driver_tag` against the function's PCI
/// identity (IommuLegacyIdentityDriverAllowed), resolves and validates bridge
/// aliasing, fences any alias siblings (db:s13:03), and assigns legacy identity
/// idempotently for driver restarts.
::duetos::core::Result<void> IommuRequestLegacyIdentity(u16 segment, u8 bus, u8 dev, u8 func, const char* driver_tag);

/// One recorded DMA fault.
struct IommuFaultInfo
{
    IommuVendor vendor = IommuVendor::None;
    u16 segment = 0;
    u16 sid = 0;   ///< Requester id bus:dev.func
    u64 addr = 0;  ///< Faulting (page) address
    u8 reason = 0; ///< VT-d fault reason; AMD event flags low byte
    bool write = false;
    u64 count = 0; ///< Faults recorded from this sid so far
};

/// Lock-free, IRQ-safe producer for the fault ring (fixed 64 slots; overrun
/// drops the oldest unread record and is counted). The VT-d fault IRQ and the
/// AMD event drain call this through their sinks.
void IommuFaultRecord(IommuVendor vendor, u16 segment, u16 sid, u64 addr, u8 reason, bool write);

/// Install IommuFaultRecord as the VT-d and AMD-Vi fault sink. Called by
/// IommuEnableAtBoot; exposed for host tests.
void IommuInstallFaultSinks();

/// Resolver from a requester id to the attached driver's tag; boot_bringup
/// installs mm::DmaDeviceNoteFault. nullptr = no tags.
using IommuFaultTagResolver = const char* (*)(u16 segment, u16 bdf, u64* count_out);
void IommuSetFaultTagResolver(IommuFaultTagResolver resolver);

/// Process context (heartbeat): drain VT-d fault records and the AMD-Vi event
/// log into the ring, then for each record: resolve the driver tag, count it
/// per source, emit one rate-limited `[iommu] DMA fault vendor= sid= driver=
/// addr= reason= rw=` line + KLOG_WARN, fire ProbeId::kIommuDmaFault, and at
/// kDmaFaultStormThreshold faults from one source switch its fault reporting
/// off (VT-d context FPD / AMD DTE SuppressFault) once. Returns the number of
/// records consumed.
u32 IommuFaultPoll();

/// Most recent fault recorded from requester `bdf` (any vendor, segment 0),
/// or from the alias id its DMA attach claimed (a function behind a bridge
/// faults with the alias id), whichever is more recent.
bool IommuLastFaultFor(u16 bdf, IommuFaultInfo* out);

/// Ring records lost to overrun since boot.
u64 IommuFaultDropCount();

/// Writer serialisation for a vendor interrupt-remap enable path (VT-d and
/// AMD-Vi each own one flag). The enable sequence polls hardware completions,
/// so it does not run under a spinlock: a second concurrent enable sees
/// Owned() == false and returns Busy instead of racing the first on the shared
/// table state. Readers never take it; they read the published state with
/// acquire loads. Non-copyable; scope-bound; any thread.
class IrEnableGuard
{
  public:
    explicit IrEnableGuard(bool* flag) : m_flag(flag), m_owned(!__atomic_exchange_n(flag, true, __ATOMIC_ACQUIRE)) {}
    ~IrEnableGuard()
    {
        if (m_owned)
            __atomic_store_n(m_flag, false, __ATOMIC_RELEASE);
    }
    IrEnableGuard(const IrEnableGuard&) = delete;
    IrEnableGuard& operator=(const IrEnableGuard&) = delete;
    bool Owned() const { return m_owned; }

  private:
    bool* m_flag;
    bool m_owned;
};

#if defined(DUETOS_HOST_TEST)
void IommuResetForHostTest();
void IommuSetDetectedVendorForHostTest(IommuVendor vendor);
/// Host builds have no vendor ProgramAndEnable; this sets the outcome
/// IommuEnableAtBoot sees (true = Ok, false = IoError). Unset = Unsupported.
void IommuSetEnableResultForHostTest(bool ok);
void IommuSetIntrRemapWaitHwForHostTest(bool wait_hw_ready);
/// Position the monotonic unified domain-id cursor (wrap tests at 0xFFFE).
void IommuSetNextUnifiedDomainIdForHostTest(u16 next);
/// Host test: IommuDestroyDeviceDomain(`domain_id`) fails with IoError and
/// leaves the domain active, until cleared with 0 (or IommuResetForHostTest).
void IommuFailDomainDestroyForHostTest(u16 domain_id);
/// Host test: IommuDestroyDeviceDomain(`domain_id`) detaches the backend
/// domain and then fails the post-detach flush with Timeout, so the backend
/// id is quarantined and the unified slot is released while the call returns
/// an error. Up to four ids; 0 (or IommuResetForHostTest) clears them all.
void IommuFailDomainDestroyFlushForHostTest(u16 domain_id);
u64 IommuHostBackendDestroyCountForTest();
/// Host test: DMA from `bdf` reaches the IOMMU as `alias_bdf` (same id
/// clears). IommuResetForHostTest drops every injected alias and claim.
void IommuSetDmaAliasForHostTest(u16 bdf, u16 alias_bdf);
/// Host test: with no IommuSetDmaAliasForHostTest override for a function,
/// resolve its alias with the real pci::DmaAliasResolve over `bridges`
/// (copied, at most 16; count 0 = every function uses its own id).
void IommuSetDmaAliasBridgesForHostTest(const pci::DmaAliasBridge* bridges, u32 count);
/// Host test: the PCI device table reads as "rescan in flight" (attach Busy).
void IommuSetDmaAliasTopologyBusyForHostTest(bool busy);
/// Host test: alias domain mirrored for DMA handle `handle` (0 = none).
u16 IommuDmaAliasDomainForHostTest(u16 handle);
/// Host test: reserve `id` (segment 0) as the legacy-identity walk does.
bool IommuRecordLegacyIdForHostTest(u16 id);
/// Host test: intercept AMD-Vi 64-bit MMIO register writes (e.g. kRegCmdTail)
/// to simulate hardware command-ring execution and completion-wait stores.
using AmdViHostMmioWriteHook = void (*)(void* mmio, u32 offset, u64 value);
void AmdViSetHostMmioWriteHookForHostTest(AmdViHostMmioWriteHook hook);
/// Host test: inject skipped firmware IOMMU unit counts (db:s13:02).
void VtdSetSkippedUnitCountForHostTest(u32 count);
void AmdViSetSkippedUnitCountForHostTest(u32 count);
/// Host test: register synthetic sibling functions behind an aliasing bridge
/// to test BME fencing and fail-closed refusal (db:s13:03).
struct IommuHostAliasSibling
{
    u16 bdf = 0u;
    u16 alias_bdf = 0u;
    u32 cmd_reg = 0u;
    bool sticky_bme = false;
    bool unreadable = false;
    bool is_ancestor_bridge = false;
};
void IommuAddHostAliasSiblingForHostTest(const IommuHostAliasSibling& sib);
bool IommuGetHostAliasSiblingCmdForHostTest(u16 bdf, u32* cmd_out);
/// Host test: register synthetic PCI function identity for
/// IommuRequestLegacyIdentity tests (db:s13:01).
struct IommuHostPciFunction
{
    u16 bdf = 0u;
    u16 vendor_id = 0u;
    u8 class_code = 0u;
    u8 subclass = 0u;
    u8 prog_if = 0u;
};
void IommuRegisterHostPciFunctionForHostTest(const IommuHostPciFunction& fn);
void IommuAttachVtdHostBackend(const PageTableMemOps& ops, vtd_paging::VtdPagingState* state,
                               const UnityRange* extra_unity = nullptr, u32 extra_unity_count = 0u);
void IommuAttachAmdViHostBackend(const PageTableMemOps& ops, amdvi::AmdViDte* dte_table, u32 dte_entries,
                                 const AmdViPagingState* state, const UnityRange* extra_unity = nullptr,
                                 u32 extra_unity_count = 0u, AmdViIommuInfo* flush_iommu = nullptr);
#endif

} // namespace duetos::drivers::iommu
