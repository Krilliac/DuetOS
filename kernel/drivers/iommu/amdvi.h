#pragma once

#include "drivers/iommu/amdvi_regs.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — AMD-Vi (AMD IOMMU) register decode, Device Table + I/O page-table
 * construction, Command Buffer / Event Log ring management, and translation
 * enable.
 *
 * Mirror of kernel/drivers/iommu/vtd.{h,cpp} + vtd_paging.{h,cpp} for AMD
 * platforms advertising an ACPI IVRS table (parsed by drivers/iommu/ivrs.cpp).
 *
 * Lifecycle (wired via drivers/iommu/iommu.cpp):
 *   1. IvrsInit()              — parse ACPI IVRS table (IVHD + IVMD records)
 *   2. AmdViInit()             — map each IVHD's 16 KiB MMIO window, decode EFR
 *   3. AmdViPagingInit()       — allocate shared Device Table + 4-level identity
 *                                page tables (PML4 + PDPT w/ 512 x 1 GiB leaves)
 *                                and validate IVMD identity ranges
 *   4. AmdViProgramAndEnable() — allocate per-IOMMU 4 KiB Command Buffer + Event
 *                                Log rings, program bases, run global invalidation
 *                                + COMPLETION_WAIT, and set Control.IommuEn
 *   5. AmdViPollEvents()       — drain Event Log ring entries, advance EventHead,
 *                                clear sticky Status bits
 *
 * Context: kernel. AmdViInit runs once after IvrsInit(). AmdViProgramAndEnable
 * is gated by IommuEnableEffective() at the boot site.
 */

namespace duetos::drivers::iommu
{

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
    bool ga_sup;   // Guest APIC support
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
    u32 pt_levels;         // 4 (4-level default; PDPT also directly usable as 3-level)
    u32 ivmd_region_count; // Validated IVMD identity regions covered
};

struct AmdViEventStats
{
    u64 events_drained;
    u64 overflows;
    amdvi::AmdViEvent last_event;
};

/// Map each IVHD's 16 KiB MMIO window and decode its Extended Feature Register.
/// Idempotent. No-op if IvrsPresent() is false.
void AmdViInit();

/// True if at least one AMD-Vi IOMMU was discovered and mapped.
bool AmdViAvailable();

/// Number of discovered and mapped AMD-Vi IOMMUs.
u32 AmdViIommuCount();

/// Retrieve the idx-th AMD-Vi IOMMU descriptor, or nullptr if out of range
/// or AmdViAvailable() is false.
const AmdViIommuInfo* AmdViGetIommu(u32 idx);

/// Allocate the shared Device Table + 4-level identity-passthrough I/O page
/// tables (PML4 + PDPT with 512 x 1 GiB leaves) and populate every DTE.
/// Idempotent: subsequent calls return the cached state.
::duetos::core::Result<AmdViPagingState> AmdViPagingInit();

/// Retrieve the cached AmdViPagingState, or BadState if AmdViPagingInit has
/// not succeeded yet.
::duetos::core::Result<AmdViPagingState> AmdViPagingGet();

/// Allocate per-IOMMU 4 KiB Command Buffer + Event Log rings (if not already
/// allocated), program DeviceTableBase / CommandBufferBase / EventLogBase,
/// enable Command Buffer + Event Log, submit global invalidation +
/// COMPLETION_WAIT, and set Control.IommuEn. Idempotent.
::duetos::core::Result<void> AmdViProgramAndEnable();

/// Poll the Event Log ring on every discovered AMD-Vi IOMMU, decoding and
/// logging pending 128-bit events, advancing EventHead, and clearing sticky
/// EventOverflow / EventLogInt status bits. Returns total events drained.
u32 AmdViPollEvents();

/// Snapshot of cumulative AMD-Vi Event Log drain telemetry.
AmdViEventStats AmdViEventStatsSnapshot();

/// Decode EFR / Control / Status from a 16 KiB AMD-Vi MMIO register window.
/// Pure MMIO reader — exposed for self-test and host unit tests.
void AmdViDecodeFromMmio(AmdViIommuInfo* info, void* mmio, u64 ivhd_efr_fallback = 0);

/// Enqueue one 128-bit command descriptor into an IOMMU's 4 KiB Command Buffer
/// ring and advance `CmdTail`. Returns false if the ring is full or unmapped.
bool AmdViEnqueueCommand(AmdViIommuInfo& info, const amdvi::AmdViCommand& cmd);

/// Drain pending 128-bit events from one IOMMU's Event Log ring, advancing
/// `EventHead` and RW1C-clearing sticky EventOverflow/EventLogInt status bits.
u32 AmdViDrainEventsOnMmio(AmdViIommuInfo& info, amdvi::AmdViEvent* last_out, bool* overflow_out, bool log_serial);

/// Program one IOMMU's MMIO register window with the given paging state and
/// ring buffers, issue invalidation + COMPLETION_WAIT, and enable translation.
/// When `wait_hw_ready` is false (synthetic MMIO self-test / host test), skips
/// hardware-driven Status/CmdHead spin waits after verifying register writes.
::duetos::core::Result<void> AmdViProgramOneMmio(AmdViIommuInfo& info, const AmdViPagingState& paging,
                                                 bool wait_hw_ready = true);

/// Pure software walk simulating AMD-Vi DTE -> 4-level/3-level page-table
/// translation over caller-supplied tables (no global state required).
::duetos::core::Result<u64> AmdViWalkTables(const amdvi::AmdViDte* dte_table, u32 dte_entries, const u64* pml4,
                                            u64 pml4_phys, const u64* pdpt, u64 pdpt_phys, u16 devid, u64 iova,
                                            bool require_write = false);

/// Boot-time self-test mirroring VtdSelfTest(): validates synthetic 16 KiB
/// MMIO decode, DTE encode/decode, 4-level + 3-level software walk, 4 KiB
/// Command Buffer enqueue + COMPLETION_WAIT / INVALIDATE_IOMMU_ALL, and Event
/// Log drain + EventHead advance while preserving all live hardware state.
/// Emits `[amdvi-selftest] PASS`.
void AmdViSelfTest();

#if defined(DUETOS_HOST_TEST)
void AmdViResetForHostTest();
bool AmdViRegisterFakeIommuForHostTest(const AmdViIommuInfo& info);
#endif

} // namespace duetos::drivers::iommu
