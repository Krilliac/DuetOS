#pragma once

#include "drivers/iommu/amdvi_regs.h"
#include "drivers/iommu/iommu.h"
#include "drivers/iommu/ivrs.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — AMD-Vi (AMD IOMMU) register decode, Device Table + I/O page-table
 * construction (including >512 GiB IVMD/GOP unity maps), Command Buffer /
 * Event Log ring management, safe BIOS pre-enabled re-init, per-device
 * isolation domains, and Interrupt Remapping Table (4B/16B IRTE) builders.
 *
 * Lifecycle (wired via drivers/iommu/iommu.cpp):
 *   1. IvrsInit()              — parse ACPI IVRS table (IVHD + IVMD + SpecialDevice)
 *   2. AmdViInit()             — map each IVHD's 16 KiB MMIO window, decode EFR
 *   3. AmdViPagingInit()       — allocate shared Device Table + 4-level identity
 *                                page tables (PML4 + PDPT + >512 GiB IVMD/GOP maps)
 *   4. AmdViProgramAndEnable() — allocate rings, safely disable BIOS-pre-enabled
 *                                translation if foreign, program bases, invalidate
 *                                + COMPLETION_WAIT, and set Control.IommuEn
 *   5. AmdViPollEvents()       — drain Event Log ring entries, advance EventHead
 */

namespace duetos::drivers::iommu
{

inline constexpr u16 kAmdViDefaultDomainId = 1u;
inline constexpr u16 kAmdViFirstIsolatedDomainId = 2u;
inline constexpr u32 kAmdViMaxIsolatedDomains = 32u;
inline constexpr u32 kAmdViMaxDeviceUnityRegions = 16u;

struct AmdViIommuInfo
{
    u64 register_base_phys; // Physical MMIO base from IVHD
    void* register_mmio;    // Mapped 16 KiB virtual MMIO window
    u16 pci_segment;        // PCI segment group from IVHD
    u16 device_id;          // IOMMU PCI DeviceID from IVHD
    u8 ivhd_type;           // 0x10 / 0x11 / 0x40
    u8 ivhd_flags;          // IVHD flags byte

    // Raw MMIO registers captured at decode time.
    u64 efr_raw;
    u64 control_raw;
    u64 status_raw;

    // Decoded Extended Feature Register (EFR) capabilities.
    bool pref_sup; // Prefetch support
    bool ppr_sup;  // Peripheral Page Request support
    bool xt_sup;   // x2APIC support
    bool nx_sup;   // No-Execute support
    bool gt_sup;   // Guest Translation support
    bool ia_sup;   // INVALIDATE_IOMMU_ALL command support
    bool ga_sup;   // Guest APIC support (128-bit IRTEs)
    bool he_sup;   // Hardware Error registers support
    bool pc_sup;   // Performance Counters support
    u8 hats;       // Host Address Translation Size (0=4-lvl, 1=5-lvl, 2=6-lvl)
    u8 pas_max;    // Max PASID width

    // Per-IOMMU 4 KiB Command Buffer + Event Log rings + completion-wait word.
    u64 cmd_buf_phys;
    void* cmd_buf_virt;
    u64 event_log_phys;
    void* event_log_virt;
    u64 completion_phys;
    volatile u64* completion_virt;
    u32 cmd_tail_offset;
    u32 event_head_offset;
    bool enabled;
};

struct AmdViPagingState
{
    u64 dev_table_phys;    // Physical base of contiguous Device Table
    u32 dev_table_bytes;   // Device Table byte size (4 KiB .. 2 MiB)
    u32 dev_table_entries; // Number of 32-byte DTEs (dev_table_bytes / 32)
    u64 pml4_phys;         // 4-level I/O PML4 root (mode = 4)
    u64 pdpt_phys;         // 3-level I/O PDPT (512 x 1 GiB identity leaves)
    u32 pt_levels;         // 4 (4-level default)
    u32 ivmd_region_count; // Validated IVMD identity regions covered
    bool passthrough_hw;   // DTE Mode=0 passthrough configured
    bool passthrough_fallback_identity;
    u32 unity_region_count;      // Merged IVMD + critical unity regions
    u32 high_unity_region_count; // Unity regions > 512 GiB mapped in PML4
};

struct AmdViPagingBuildConfig
{
    IommuPolicyMode policy = IommuPolicyMode::Strict;
    bool allow_hw_passthrough = true;
    const UnityRange* unity_regions = nullptr;
    u32 unity_region_count = 0;
};

struct AmdViDeviceDomain
{
    bool active = false;
    u16 pci_segment = 0;
    u16 devid = 0; // PCI BDF (bus<<8)|(dev<<3)|func
    u16 domain_id = 0;
    u64 pml4_phys = 0;
    u32 unity_count = 0;
    UnityRange unity_regions[kAmdViMaxDeviceUnityRegions]{};
    u32 mapped_page_count = 0;
};

struct AmdViEventStats
{
    u64 events_drained;
    u64 overflows;
    amdvi::AmdViEvent last_event;
};

/// AMD-Vi 128-bit (16-byte) Interrupt Remapping Table Entry (EFR.GASup / XTSup).
struct alignas(16) AmdViIrte16B
{
    u64 qword[2] = {0, 0};
};
static_assert(sizeof(AmdViIrte16B) == 16, "AMD-Vi 128-bit IRTE must be exactly 16 bytes");

enum class AmdViIntType : u8
{
    Fixed = 0u,
    Arbitrated = 1u,
    Smi = 2u,
    Nmi = 4u,
    Init = 5u,
    ExtInt = 7u,
};

struct AmdViIrteConfig
{
    bool remap_en = true;
    bool sup_iopf = false;
    AmdViIntType int_type = AmdViIntType::Fixed;
    bool rq_eoi = false;
    bool logical_dest = false; // DM: 0=physical, 1=logical
    bool guest_mode = false;
    u32 dest_apic_id = 0; // 8-bit for 4B IRTE; up to 32-bit x2APIC ID for 16B IRTE
    u8 vector = 0;
};

/// Map each IVHD's 16 KiB MMIO window and decode its Extended Feature Register.
void AmdViInit();

/// True if at least one AMD-Vi IOMMU was discovered and mapped.
bool AmdViAvailable();

/// Number of discovered and mapped AMD-Vi IOMMUs.
u32 AmdViIommuCount();

/// Retrieve the idx-th AMD-Vi IOMMU descriptor, or nullptr if out of range.
const AmdViIommuInfo* AmdViGetIommu(u32 idx);

/// Build the default DTE configuration for `policy` (`Strict` = 4-level PT in
/// Domain 1; `Passthrough` = Mode=0 when `allow_hw_passthrough`, else 4-level
/// identity fallback).
[[nodiscard]] amdvi::AmdViDteConfig AmdViBuildDefaultDteConfig(IommuPolicyMode policy, u64 pml4_phys,
                                                               bool allow_hw_passthrough = true);

/// Identity-map `[phys_start, phys_end)` into a 4-level AMD-Vi PML4 using
/// optimal aligned 1 GiB / 2 MiB / 4 KiB leaves (supports up to 256 TiB / 48-bit).
::duetos::core::Result<void> AmdViMapIdentityRangeWithOps(const PageTableMemOps& ops, u64 pml4_phys, u64 phys_start,
                                                          u64 phys_end, bool ir, bool iw);

/// Build AMD-Vi shared PML4 + PDPT (512 GiB + >512 GiB IVMD/GOP unity maps)
/// and populate caller-provided Device Table memory using `PageTableMemOps`.
::duetos::core::Result<AmdViPagingState> AmdViPagingBuildWithOps(const PageTableMemOps& ops, amdvi::AmdViDte* dte_virt,
                                                                 u64 dte_phys, u32 dte_bytes,
                                                                 const AmdViPagingBuildConfig& cfg);

/// Allocate the shared Device Table + 4-level identity/unity I/O page tables
/// (covering [0, 512 GiB) plus any >512 GiB IVMD/critical GOP unity regions)
/// and populate every DTE according to `IommuGetPolicyMode()`.
::duetos::core::Result<AmdViPagingState> AmdViPagingInit();

/// Retrieve the cached AmdViPagingState, or BadState if AmdViPagingInit has
/// not succeeded yet.
::duetos::core::Result<AmdViPagingState> AmdViPagingGet();

/// Safely disable translation, Command Buffer, and Event Log on one MMIO window.
::duetos::core::Result<void> AmdViDisableOnMmio(AmdViIommuInfo& info, bool wait_hw_ready = true);

/// Submit INVALIDATE_DEVTAB_ENTRY (optional) + INVALIDATE_IOMMU_PAGES +
/// COMPLETION_WAIT on one IOMMU and await completion when `wait_hw_ready`.
::duetos::core::Result<void> AmdViCompletePaging(AmdViIommuInfo& info, u16 devid, u16 domain_id, u64 iova,
                                                 bool invalidate_devtab, bool all_pages, bool wait_hw_ready = true);

/// Allocate per-IOMMU Command Buffer + Event Log rings, safely disable any
/// BIOS-pre-enabled translation with foreign roots, program bases, run global
/// invalidation + COMPLETION_WAIT, and set Control.IommuEn.
::duetos::core::Result<void> AmdViProgramAndEnable();

/// Poll the Event Log ring on every discovered AMD-Vi IOMMU.
u32 AmdViPollEvents();

/// Snapshot of cumulative AMD-Vi Event Log drain telemetry.
AmdViEventStats AmdViEventStatsSnapshot();

/// Decode EFR / Control / Status from a 16 KiB AMD-Vi MMIO register window.
void AmdViDecodeFromMmio(AmdViIommuInfo* info, void* mmio, u64 ivhd_efr_fallback = 0);

/// Enqueue one 128-bit command descriptor into an IOMMU's 4 KiB Command Buffer.
bool AmdViEnqueueCommand(AmdViIommuInfo& info, const amdvi::AmdViCommand& cmd);

/// Drain pending 128-bit events from one IOMMU's Event Log ring.
u32 AmdViDrainEventsOnMmio(AmdViIommuInfo& info, amdvi::AmdViEvent* last_out, bool* overflow_out, bool log_serial);

/// Program one IOMMU's MMIO register window with the given paging state and
/// ring buffers, safely disabling BIOS-pre-enabled foreign translation if
/// active, issuing invalidation + COMPLETION_WAIT, and enabling translation.
::duetos::core::Result<void> AmdViProgramOneMmio(AmdViIommuInfo& info, const AmdViPagingState& paging,
                                                 bool wait_hw_ready = true, bool* disabled_preenabled_out = nullptr);

/// Pure software walk simulating AMD-Vi DTE -> 4-level/3-level page-table
/// translation over caller-supplied tables (no global state required).
::duetos::core::Result<u64> AmdViWalkTables(const amdvi::AmdViDte* dte_table, u32 dte_entries, const u64* pml4,
                                            u64 pml4_phys, const u64* pdpt, u64 pdpt_phys, u16 devid, u64 iova,
                                            bool require_write = false);

/// General multi-level software walk (PML4 -> PDPT -> PD -> PT with 1G/2M/4K
/// leaves and Mode=0 passthrough) over `PageTableMemOps`.
::duetos::core::Result<u64> AmdViWalkWithOps(const PageTableMemOps& ops, const amdvi::AmdViDte* dte_table,
                                             u32 dte_entries, u16 devid, u64 iova, bool require_write = false);

/// Per-device isolation domain assignment + page map/unmap over `PageTableMemOps`.
/// Always preserves matching IVMD and critical unity regions (fail-closed on overlap).
::duetos::core::Result<u16> AmdViAssignDeviceDomainWithOps(const PageTableMemOps& ops, amdvi::AmdViDte* dte_table,
                                                           u32 dte_entries, AmdViDeviceDomain* domains, u32 max_domains,
                                                           u16 pci_segment, u16 devid, const UnityRange* all_unity,
                                                           u32 all_unity_count);

::duetos::core::Result<void> AmdViMapDevicePagesWithOps(const PageTableMemOps& ops, AmdViDeviceDomain& domain, u64 iova,
                                                        u64 phys, u32 page_count, bool ir, bool iw);

::duetos::core::Result<void> AmdViUnmapDevicePagesWithOps(const PageTableMemOps& ops, AmdViDeviceDomain& domain,
                                                          u64 iova, u32 page_count);

/// Kernel-wired per-device isolation domain helpers (flush DevTab + IOTLB via Command Buffer).
::duetos::core::Result<u16> AmdViAssignDeviceDomain(u16 devid, u16 pci_segment = 0);
::duetos::core::Result<void> AmdViMapDevicePages(u16 devid, u64 iova, u64 phys, u32 page_count, bool ir = true,
                                                 bool iw = true);
::duetos::core::Result<void> AmdViUnmapDevicePages(u16 devid, u64 iova, u32 page_count);
const AmdViDeviceDomain* AmdViLookupDeviceDomain(u16 devid);

/// Pure AMD-Vi Interrupt Remapping Table Entry (IRTE) encoders & decoders:
///   - 4-byte legacy IRTE (AMD IOMMU Spec §2.2.5.1, Table 20)
///   - 16-byte GA/x2APIC IRTE (AMD IOMMU Spec §2.2.5.2, Table 21)
[[nodiscard]] u32 EncodeAmdViIrte4B(const AmdViIrteConfig& cfg);
[[nodiscard]] AmdViIrteConfig DecodeAmdViIrte4B(u32 raw);
[[nodiscard]] AmdViIrte16B EncodeAmdViIrte16B(const AmdViIrteConfig& cfg);
[[nodiscard]] AmdViIrteConfig DecodeAmdViIrte16B(const AmdViIrte16B& irte);

/// Validate whether an AMD-Vi unit supports Interrupt Remapping (and optionally
/// x2APIC `EFR.XTSup` and 128-bit Guest APIC IRTEs `EFR.GASup`).
[[nodiscard]] bool AmdViInterruptRemapReady(const AmdViIommuInfo& info, bool require_x2apic = false,
                                            bool require_16b_ga = false);

/// Match an IOAPIC or HPET handle against decoded IVHD SpecialDevice entries.
[[nodiscard]] bool AmdViMatchSpecialDeviceId(const IvrsSpecialDevice* devices, u32 count,
                                             IvrsSpecialDeviceVariety variety, u8 handle, u16* out_source_devid);

/// Boot-time self-test. Emits `[amdvi-selftest] PASS`.
void AmdViSelfTest();

#if defined(DUETOS_HOST_TEST)
void AmdViResetForHostTest();
bool AmdViRegisterFakeIommuForHostTest(const AmdViIommuInfo& info);
#endif

} // namespace duetos::drivers::iommu
