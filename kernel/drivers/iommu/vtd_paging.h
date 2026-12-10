#pragma once

#include "drivers/iommu/iommu.h"
#include "drivers/iommu/vtd.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — Intel VT-d second-level page-table builder, RMRR/GOP unity-region
 * mapper (including >512 GiB via 4-level / 48-bit AGAW), hardware passthrough
 * (ECAP.PT TT=0x2) with identity fallback, and per-BDF isolation domains.
 *
 * Domain layout:
 *   - Domain 1 (`kDefaultSharedDomainId`) : shared identity + RMRR/GOP unity
 *     domain used by all devices by default.
 *   - Domains 2..33 (`kFirstIsolatedDomainId`..): dedicated per-BDF isolated
 *     DMA domains allocated via `VtdAssignDeviceDomain`, each preserving every
 *     matching DMAR RMRR and registered critical unity region.
 */

namespace duetos::drivers::iommu::vtd_paging
{

// Second-level page-table entry bit layout (Intel VT-d §9.4).
inline constexpr u64 kPteRead = 1ULL << 0;
inline constexpr u64 kPteWrite = 1ULL << 1;
// bits 2..6 reserved at non-root levels
inline constexpr u64 kPtePageSize = 1ULL << 7; // SP — 2 MiB at PD level, 1 GiB at PDPT level

// Root-Table-Entry bit layout (Intel VT-d §9.1).
inline constexpr u64 kRteLowPresent = 1ULL << 0;

// Context-Table-Entry bit layout (Intel VT-d §9.3).
inline constexpr u64 kCteLowPresent = 1ULL << 0;
inline constexpr u64 kCteLowFpd = 1ULL << 1; // Fault Processing Disable — keep 0
inline constexpr u64 kCteLowTtUntranslatedSlpt = 0ULL << 2;
inline constexpr u64 kCteLowTtPassThrough = 2ULL << 2;
inline constexpr u64 kCteLowTtMask = 3ULL << 2;

inline constexpr u64 kCteHighAw3Level = 1ULL; // 39-bit AGAW (3-level)
inline constexpr u64 kCteHighAw4Level = 2ULL; // 48-bit AGAW (4-level)
inline constexpr u32 kCteHighDomainShift = 8u;
inline constexpr u64 kCteHighDomainMask = 0xFFFFULL << kCteHighDomainShift;

inline constexpr u32 kRootTableEntries = 256u;
inline constexpr u32 kContextTableEntries = 256u;
inline constexpr u32 kTableEntries = 512u;
inline constexpr u32 kPdptEntries = 512u;
inline constexpr u64 kPageBytes = 4096ULL;
inline constexpr u64 kMiB2 = 2ULL * 1024ULL * 1024ULL;
inline constexpr u64 kGiB = 1ULL << 30;
inline constexpr u64 kPhysAddrMask = 0x000FFFFFFFFFF000ULL;

inline constexpr u16 kDefaultSharedDomainId = 1u;
inline constexpr u16 kFirstIsolatedDomainId = 2u;
inline constexpr u32 kMaxIsolatedDomains = 32u;
inline constexpr u32 kMaxDeviceUnityRegions = 16u;

struct VtdPagingState
{
    u64 root_table_phys;    // RTADDR value the IOMMU should be programmed with
    u64 context_table_phys; // shared across all 256 root entries initially
    u64 pdpt_phys;          // shared 2nd-level PDPT covering [0, 512 GiB)
    u32 agaw_levels;        // 3 (39-bit) or 4 (48-bit)
    u64 pml4_phys;          // 4-level SLPT root (non-zero when agaw_levels == 4)
    u64 default_slpt_root;  // pdpt_phys (3-level) or pml4_phys (4-level)
    bool passthrough_hw;
    bool passthrough_fallback_identity;
    u32 unity_region_count;
    u32 high_unity_region_count;
};

struct VtdPagingBuildConfig
{
    IommuPolicyMode policy = IommuPolicyMode::Strict;
    bool hw_supports_pt = false;
    bool hw_supports_39bit = true;
    bool hw_supports_48bit = false;
    bool hw_supports_1g = true;
    bool hw_supports_2m = true;
    const UnityRange* unity_regions = nullptr;
    u32 unity_region_count = 0;
};

struct VtdDeviceDomain
{
    bool active = false;
    u16 segment = 0;
    u16 bdf = 0; // (bus << 8) | (dev << 3) | func
    u16 domain_id = 0;
    u64 slpt_root_phys = 0;
    u32 agaw_levels = 3u;
    u32 unity_count = 0;
    UnityRange unity_regions[kMaxDeviceUnityRegions]{};
    u32 mapped_page_count = 0;
    // Context-entry transition that attached this domain (old DID / P bit /
    // root split), kept so an idempotent re-assign can re-issue the exact
    // invalidation after a failed flush.
    VtdContextChange attach_change{};
};

/// Build VT-d root/context/SLPT tables using caller-supplied `PageTableMemOps`.
/// Supports 3-level (39-bit) and 4-level (48-bit) AGAW, hardware passthrough
/// (`ECAP.PT` -> `TT=0x2`) with identity fallback, and >512 GiB unity mapping.
::duetos::core::Result<VtdPagingState> VtdPagingBuildWithOps(const PageTableMemOps& ops,
                                                             const VtdPagingBuildConfig& cfg);

/// Identity-map `[phys_start, phys_end)` into a VT-d SLPT root (3-level or
/// 4-level) using optimal aligned 1 GiB / 2 MiB / 4 KiB leaves.
::duetos::core::Result<void> VtdMapIdentityRangeWithOps(const PageTableMemOps& ops, u64 slpt_root_phys, u32 agaw_levels,
                                                        u64 phys_start, u64 phys_end, bool read, bool write,
                                                        bool allow_1g = true, bool allow_2m = true);

/// Full software walk of VT-d Root -> Context -> (PML4 ->) PDPT -> PD -> PT
/// over caller-supplied `PageTableMemOps`. Handles `TT=0x2` passthrough CTEs
/// and 1 GiB / 2 MiB / 4 KiB leaves.
::duetos::core::Result<u64> VtdWalkWithOps(const PageTableMemOps& ops, const VtdPagingState& state, u8 bus, u8 dev,
                                           u8 func, u64 iova, bool require_write = false);

/// Assign `(segment, bus:dev.func)` to a dedicated isolated VT-d domain,
/// cloning its bus's context table if still shared and pre-mapping every
/// matching RMRR/critical unity region before switching the CTE. The CTE is
/// switched without ever exposing a torn entry (P cleared, then the high
/// qword with the new DID, then the present low qword; VT-d rev 4.1
/// Sec. 6.2.2.1). `change_out` (optional) receives the transition (old DID,
/// old P bit, root split) the caller must flush with
/// VtdFlushContextChangeAllIommus; an idempotent call reports the transition
/// recorded when the domain was created.
::duetos::core::Result<u16> VtdAssignDeviceDomainWithOps(const PageTableMemOps& ops, VtdPagingState& state,
                                                         VtdDeviceDomain* domains, u32 max_domains, u16 segment, u8 bus,
                                                         u8 dev, u8 func, const UnityRange* all_unity,
                                                         u32 all_unity_count, VtdContextChange* change_out = nullptr);

/// Map `page_count` contiguous 4 KiB pages `[iova -> phys]` inside an isolated
/// VT-d device domain. Fails closed with `PermissionDenied` if `[iova, end)`
/// overlaps any unity region preserved for this device.
::duetos::core::Result<void> VtdMapDevicePagesWithOps(const PageTableMemOps& ops, VtdDeviceDomain& domain, u64 iova,
                                                      u64 phys, u32 page_count, bool read, bool write);

/// Unmap `page_count` contiguous 4 KiB pages from an isolated VT-d device
/// domain. Fails closed with `PermissionDenied` if `[iova, end)` overlaps any
/// unity region preserved for this device.
::duetos::core::Result<void> VtdUnmapDevicePagesWithOps(const PageTableMemOps& ops, VtdDeviceDomain& domain, u64 iova,
                                                        u32 page_count);

/// Recursively free all frames owned by an isolated VT-d SLPT tree (3-level or
/// 4-level). Safe no-op if `ops.free_frame == nullptr` or `slpt_root_phys == 0`.
void VtdFreeSlptTreeWithOps(const PageTableMemOps& ops, u64 slpt_root_phys, u32 agaw_levels);

/// Tear down an isolated VT-d device domain by `domain_id`: detaches the device
/// CTE to `detach_mode` (`FailClosed` or `RestoreDefault`), clears the domain
/// slot for reuse, optionally returns the detached SLPT root/levels so callers
/// can flush hardware before reclaiming frames, and frees the SLPT tree when
/// `ops.free_frame != nullptr`.
::duetos::core::Result<void> VtdDestroyDeviceDomainWithOps(const PageTableMemOps& ops, VtdPagingState& state,
                                                           VtdDeviceDomain* domains, u32 max_domains, u16 domain_id,
                                                           IommuDetachMode detach_mode = IommuDetachMode::FailClosed,
                                                           u64* detached_root_out = nullptr,
                                                           u32* detached_agaw_out = nullptr);

/// Allocate the root + context + identity/unity page tables and wire them
/// together. Idempotent: a second call returns the same VtdPagingState.
::duetos::core::Result<VtdPagingState> VtdPagingInit();

/// Read the current VtdPagingState (after a successful VtdPagingInit).
::duetos::core::Result<VtdPagingState> VtdPagingGet();

/// Software walk against the live kernel VT-d paging state.
::duetos::core::Result<u64> VtdWalk(u8 bus, u8 dev, u8 func, u64 iova);

/// Kernel-wired per-device isolation domain assignment, page map/unmap, and
/// teardown (flushes hardware context cache + IOTLB after table updates).
::duetos::core::Result<u16> VtdAssignDeviceDomain(u8 bus, u8 dev, u8 func, u16 segment = 0);
::duetos::core::Result<void> VtdMapDevicePages(u8 bus, u8 dev, u8 func, u64 iova, u64 phys, u32 page_count,
                                               bool read = true, bool write = true);
::duetos::core::Result<void> VtdUnmapDevicePages(u8 bus, u8 dev, u8 func, u64 iova, u32 page_count);
::duetos::core::Result<void> VtdMapDeviceDomainPages(u16 domain_id, u64 iova, u64 phys, u32 page_count,
                                                     bool read = true, bool write = true);
::duetos::core::Result<void> VtdUnmapDeviceDomainPages(u16 domain_id, u64 iova, u32 page_count);
::duetos::core::Result<void> VtdDestroyDeviceDomain(u16 domain_id,
                                                    IommuDetachMode detach_mode = IommuDetachMode::FailClosed);
const VtdDeviceDomain* VtdLookupDeviceDomain(u8 bus, u8 dev, u8 func);
const VtdDeviceDomain* VtdLookupDeviceDomainById(u16 domain_id);

/// Boot-time self-test. Emits `[vtd-paging-selftest] PASS`.
void VtdPagingSelfTest();

} // namespace duetos::drivers::iommu::vtd_paging
