#pragma once

#include "util/result.h"
#include "util/types.h"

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
::duetos::core::Result<void> IommuEnableAtBoot();

/// Vendor-neutral isolated device page mapping/unmapping helpers for drivers
/// that have assigned a device into an isolated DMA domain. Preserves any
/// matching RMRR/IVMD/critical unity pages (fail-closed on overlap).
::duetos::core::Result<void> MapDevicePages(u16 bdf, u64 iova, u64 phys, u32 page_count, bool read = true,
                                            bool write = true);
::duetos::core::Result<void> UnmapDevicePages(u16 bdf, u64 iova, u32 page_count);

#if defined(DUETOS_HOST_TEST)
void IommuResetForHostTest();
#endif

} // namespace duetos::drivers::iommu
