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

// Domain layout mirrors VT-d (vtd_paging.h): 1 = default (unity-only in a
// Strict kernel boot), 2 = legacy 512 GiB identity for unconverted drivers
// (Strict only), 3.. = isolated per-device domains, ids handed out
// round-robin with failed-flush ids quarantined.
inline constexpr u16 kAmdViDefaultDomainId = 1u;
inline constexpr u16 kAmdViLegacyIdentityDomainId = 2u;
inline constexpr u16 kAmdViFirstIsolatedDomainId = 3u;
inline constexpr u32 kAmdViMaxIsolatedDomains = 64u;
inline constexpr u32 kAmdViMaxDeviceUnityRegions = 16u;
inline constexpr u32 kAmdViMaxQuarantinedDomainIds = 16u;

// AMD-Vi DTE Qword 2 Interrupt Remapping bitfields (AMD IOMMU Spec §2.2.2 Table 7).
inline constexpr u32 kAmdViDteQ2IntTabLenShift = 1u; // bits 4:1 (DTE 132:129)
inline constexpr u64 kAmdViDteQ2IntTabLenMask = 0xFULL << kAmdViDteQ2IntTabLenShift;
inline constexpr u64 kAmdViDteQ2Ig = 1ULL << 5u;                          // bit 5 (DTE 133): Ignore Unmapped
inline constexpr u64 kAmdViDteQ2IntTableRootMask = 0x000FFFFFFFFFFFC0ULL; // bits 51:6 (DTE 179:134, 64B-aligned)
// IntCtl is DTE bits 189:188 (qword-2 bits 61:60): Linux
// drivers/iommu/amd/amd_iommu_types.h DTE_IRQ_REMAP_INTCTL_MASK (0x3ULL << 60),
// remap = DTE_IRQ_REMAP_INTCTL (2ULL << 60). A shift of 59 put "remap" (10b)
// at DTE 188, which hardware reads as IntCtl=01b (forward unmapped).
inline constexpr u32 kAmdViDteQ2IntCtlShift = 60u; // bits 61:60 (DTE 189:188)
inline constexpr u64 kAmdViDteQ2IntCtlMask = 0x3ULL << kAmdViDteQ2IntCtlShift;
inline constexpr u64 kAmdViDteQ2IrFieldMask =
    amdvi::kDteQ2Iv | kAmdViDteQ2IntTabLenMask | kAmdViDteQ2Ig | kAmdViDteQ2IntTableRootMask | kAmdViDteQ2IntCtlMask;

inline constexpr u8 kAmdViDteIntCtlAbort = 0u;   // 00b: target abort interrupts
inline constexpr u8 kAmdViDteIntCtlForward = 1u; // 01b: forward interrupts unmapped
inline constexpr u8 kAmdViDteIntCtlRemap = 2u;   // 10b: map via per-device IRT
inline constexpr u8 kAmdViMaxIntTabLen = 11u;    // 2^11 = 2048 entries max per spec

inline constexpr u32 kAmdViMaxManagedIrteEntries = 512u;
inline constexpr u32 kAmdViMaxLiveIrTables = 32u;
inline constexpr u32 kAmdViDefaultIrteEntries = 256u;
inline constexpr u32 kAmdViMsiBaseAddr = 0xFEE00000U;
inline constexpr u32 kAmdViMsiBaseMask = 0xFFF00000U;
inline constexpr u32 kAmdViMsiIndexMask = 0x7FFU; // bits 10:0 index up to 2048 IRT entries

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
    // Strict unity-only default (DP-20): `pml4_phys` is then the unity-only
    // default root and `legacy_pml4_phys` the 512 GiB identity tree.
    bool default_unity_only;
    u64 legacy_pml4_phys;
};

struct AmdViPagingBuildConfig
{
    IommuPolicyMode policy = IommuPolicyMode::Strict;
    bool allow_hw_passthrough = true;
    const UnityRange* unity_regions = nullptr;
    u32 unity_region_count = 0;
    /// Strict only: unity-only default domain plus the legacy identity tree.
    bool strict_unity_only = false;
};

/// Isolated domain-id allocator state (round-robin over
/// [kAmdViFirstIsolatedDomainId, 0xFFFF], quarantined ids never reused).
/// Callers serialise access with the domain table it pairs with.
struct AmdViDidAllocator
{
    u16 next_did = kAmdViFirstIsolatedDomainId;
    u32 quarantined_count = 0u;
    u16 quarantined_dids[kAmdViMaxQuarantinedDomainIds]{};
};

/// Never hand `domain_id` out again (its destroy flush failed). False when
/// the list is full; the allocator then refuses every new domain.
bool AmdViQuarantineDomainId(AmdViDidAllocator& alloc, u16 domain_id);

/// Replace the DTE at `slot` with `next` without exposing a torn entry to the
/// IOMMU's walker: qword 0 is first rewritten with IR=IW=0 (V=1, TV=1: every
/// DMA aborted), then qwords 1..3, then qword 0 of `next` last. V=0 is never
/// used as the intermediate state because a V=0 DTE does not translate. The
/// caller must then issue INVALIDATE_DEVTAB_ENTRY + COMPLETION_WAIT.
void AmdViWriteDte(amdvi::AmdViDte* slot, const amdvi::AmdViDte& next);

/// `next_cfg` encoded with the interrupt-remapping qwords (2 and 3: IV,
/// IntTabLen, IG, IntTableRootPtr, IntCtl, the pass bits) taken from `current`,
/// so a translation change never drops a live interrupt-remapping setup.
[[nodiscard]] amdvi::AmdViDte AmdViComposeDtePreservingIr(const amdvi::AmdViDte& current,
                                                          const amdvi::AmdViDteConfig& next_cfg);

/// The blocked DTE (V=1, TV=1, Mode=0, IR=IW=0) with `current`'s interrupt
/// qwords preserved: every DMA from the device aborts.
[[nodiscard]] amdvi::AmdViDte AmdViBlockedDte(const amdvi::AmdViDte& current);

#if defined(DUETOS_HOST_TEST)
/// Host-test hook observing every DTE qword store made by AmdViWriteDte.
using AmdViDteStoreHook = void (*)(const amdvi::AmdViDte* slot, u32 qword, u64 value);
void AmdViSetDteStoreHookForHostTest(AmdViDteStoreHook hook);
#endif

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

/// Poll the Event Log ring on every discovered AMD-Vi IOMMU (process
/// context; logs each event, prints what the event-log IRQ deferred).
/// Opens a new event-IRQ burst window and re-arms a unit the rate limit
/// masked.
u32 AmdViPollEvents();

/// AMD-Vi event-log interrupt handler (vector from AmdViArmEventIrq).
/// IRQ-safe: no allocation, no serial output, never spins on another
/// drainer. Drains every unit through the same serialised path as
/// AmdViPollEvents; I/O page faults go to the fault sink, other events are
/// printed by the next AmdViPollEvents.
/// Rate limited per unit (kAmdViEventIrqBurstPerPoll): a device that keeps
/// faulting cannot hold the interrupt's CPU in drains.
void AmdViHandleEventIrq();

/// Give every enabled segment-0 unit with its event log on an event-log MSI
/// (one shared pool vector, BSP destination) and set Control.EventIntEn.
/// Call once after LAPIC + IOAPIC bring-up. Returns the units armed; 0
/// leaves the heartbeat poll as the only drain (silent when no unit is
/// eligible). The IRQ captures into the fault ring (no hardware event-log
/// overflow); reporting stays at heartbeat cadence, same as VT-d.
u32 AmdViArmEventIrq();

/// Event-log IRQ drains that may take records from one unit between two
/// AmdViPollEvents calls. The next one clears that unit's Control.EventIntEn
/// and the handler stops draining it; the poll drains it and re-arms.
inline constexpr u32 kAmdViEventIrqBurstPerPoll = 32u;

/// Event-log interrupts taken since boot.
u64 AmdViEventIrqCount();

/// Times a unit's event-log interrupt was masked by the rate limit.
u64 AmdViEventIrqThrottleCount();

/// IO_PAGE_FAULT records drained by the event-log interrupt handler itself
/// (not by a poll) since boot. Non-zero proves a fault arrived through the
/// interrupt; AmdViEventIrqCount alone only proves the MSI is routed.
u64 AmdViEventIrqFaultCount();

/// Receiver for every drained IO_PAGE_FAULT event (`write` = event flag RW,
/// 0x020). Called from AmdViDrainEventsOnMmio with no amdvi lock held.
using AmdViFaultSink = void (*)(u16 device_id, u16 segment, u64 addr, u16 flags, bool write);

/// Register (or clear with nullptr) the fault sink; iommu.cpp installs its
/// fault ring here so amdvi.cpp keeps no link dependency on it.
void AmdViSetFaultSink(AmdViFaultSink sink);

/// Snapshot of cumulative AMD-Vi Event Log drain telemetry.
AmdViEventStats AmdViEventStatsSnapshot();

/// Decode EFR / Control / Status from a 16 KiB AMD-Vi MMIO register window.
void AmdViDecodeFromMmio(AmdViIommuInfo* info, void* mmio, u64 ivhd_efr_fallback = 0);

/// Enqueue one 128-bit command descriptor into an IOMMU's 4 KiB Command Buffer.
bool AmdViEnqueueCommand(AmdViIommuInfo& info, const amdvi::AmdViCommand& cmd);

/// Drain pending 128-bit events from one IOMMU's Event Log ring. Raw,
/// unserialised: for synthetic windows (self-test, host tests) only. A
/// g_iommus[] unit is drained through AmdViPollEvents / the event-log IRQ.
/// Like a poll, it restarts an overflowed event log: process context only,
/// no amdvi lock held. `overflow_out` reports the latched EventOverflow.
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
                                                           u32 all_unity_count, AmdViDidAllocator* did_alloc = nullptr);

/// Point `devid`'s DTE at the legacy identity tree with DomainID
/// kAmdViLegacyIdentityDomainId (interrupt qwords preserved, torn-free
/// write). BadState when `paging` has no legacy tree.
::duetos::core::Result<void> AmdViAssignLegacyIdentityWithOps(amdvi::AmdViDte* dte_table, u32 dte_entries,
                                                              const AmdViPagingState& paging, u16 devid);

/// Set SuppressFault (DTE bit 97) on a valid DTE: translation unchanged, only
/// the IO_PAGE_FAULT event logging stops. NotFound when the DTE is not valid.
::duetos::core::Result<void> AmdViSetDteSuppressFaultWithOps(amdvi::AmdViDte* dte_table, u32 dte_entries, u16 devid);

/// Kernel wrappers (g_domain_lock + DEVTAB invalidation on every IOMMU).
::duetos::core::Result<void> AmdViAssignLegacyIdentity(u16 devid);
::duetos::core::Result<void> AmdViSuppressDeviceFaults(u16 devid);

::duetos::core::Result<void> AmdViMapDevicePagesWithOps(const PageTableMemOps& ops, AmdViDeviceDomain& domain, u64 iova,
                                                        u64 phys, u32 page_count, bool ir, bool iw);

::duetos::core::Result<void> AmdViUnmapDevicePagesWithOps(const PageTableMemOps& ops, AmdViDeviceDomain& domain,
                                                          u64 iova, u32 page_count);

/// Recursively free all frames owned by an isolated 4-level AMD-Vi I/O page
/// table tree. Safe no-op if `ops.free_frame == nullptr` or `pml4_phys == 0`.
void AmdViFreeIoPtTreeWithOps(const PageTableMemOps& ops, u64 pml4_phys);

/// Tear down an isolated AMD-Vi device domain by `domain_id`: detaches the
/// device DTE to `detach_mode` (`FailClosed` or `RestoreDefault`), clears the
/// domain slot for reuse, optionally returns the detached `devid` / `pml4_phys`
/// so callers can flush hardware before reclaiming frames, and frees the I/O PT
/// tree when `ops.free_frame != nullptr`.
::duetos::core::Result<void> AmdViDestroyDeviceDomainWithOps(const PageTableMemOps& ops, amdvi::AmdViDte* dte_table,
                                                             u32 dte_entries, const AmdViPagingState& paging,
                                                             AmdViDeviceDomain* domains, u32 max_domains, u16 domain_id,
                                                             IommuDetachMode detach_mode = IommuDetachMode::FailClosed,
                                                             u16* detached_devid_out = nullptr,
                                                             u64* detached_pml4_out = nullptr);

/// Kernel-wired per-device isolation domain helpers (flush DevTab + IOTLB via Command Buffer).
::duetos::core::Result<u16> AmdViAssignDeviceDomain(u16 devid, u16 pci_segment = 0);
::duetos::core::Result<void> AmdViMapDevicePages(u16 devid, u64 iova, u64 phys, u32 page_count, bool ir = true,
                                                 bool iw = true);
::duetos::core::Result<void> AmdViUnmapDevicePages(u16 devid, u64 iova, u32 page_count);
::duetos::core::Result<void> AmdViMapDeviceDomainPages(u16 domain_id, u64 iova, u64 phys, u32 page_count,
                                                       bool ir = true, bool iw = true);
::duetos::core::Result<void> AmdViUnmapDeviceDomainPages(u16 domain_id, u64 iova, u32 page_count);
::duetos::core::Result<void> AmdViDestroyDeviceDomain(u16 domain_id,
                                                      IommuDetachMode detach_mode = IommuDetachMode::FailClosed);
const AmdViDeviceDomain* AmdViLookupDeviceDomain(u16 devid);
const AmdViDeviceDomain* AmdViLookupDeviceDomainById(u16 domain_id);

/// Pure AMD-Vi Interrupt Remapping Table Entry (IRTE) encoders & decoders:
///   - 4-byte legacy IRTE (AMD IOMMU Spec §2.2.5.1, Table 20)
///   - 16-byte GA/x2APIC IRTE (AMD IOMMU Spec §2.2.5.2, Table 21)
[[nodiscard]] u32 EncodeAmdViIrte4B(const AmdViIrteConfig& cfg);
[[nodiscard]] AmdViIrteConfig DecodeAmdViIrte4B(u32 raw);
[[nodiscard]] AmdViIrte16B EncodeAmdViIrte16B(const AmdViIrteConfig& cfg);
[[nodiscard]] AmdViIrteConfig DecodeAmdViIrte16B(const AmdViIrte16B& irte);

/// DTE Interrupt Remapping configuration (Qword 2 fields: IV, IntTabLen, IG,
/// IntTableRootPtr, IntCtl).
struct AmdViDteIntRemapConfig
{
    bool iv = false;
    u8 int_tab_len = 0; // log2(entries) in [0, 11] => 1..2048 entries
    bool ignore_unmapped = false;
    u64 int_table_root_phys = 0; // 64-byte aligned physical base (< 2^52)
    u8 int_ctl = kAmdViDteIntCtlAbort;
};

/// Program/decode only the Interrupt Remapping fields in DTE Qword 2, preserving
/// DMA translation (Qwords 0/1) and legacy pass-through bits (InitPass/NMI/LINT).
::duetos::core::Result<void> AmdViProgramDteIntrRemap(amdvi::AmdViDte* dte, const AmdViDteIntRemapConfig& cfg);
[[nodiscard]] AmdViDteIntRemapConfig AmdViDecodeDteIntrRemap(const amdvi::AmdViDte& dte);

/// Build an AMD-Vi `INVALIDATE_INTERRUPT_TABLE` (opcode 0x05) command descriptor.
[[nodiscard]] amdvi::AmdViCommand AmdViMakeCmdInvalidateIntTable(u16 device_id);

/// Enqueue `INVALIDATE_INTERRUPT_TABLE(device_id)` + `COMPLETION_WAIT` on one
/// AMD-Vi Command Buffer ring and await completion when `wait_hw_ready`.
::duetos::core::Result<void> AmdViInvalidateInterruptTable(AmdViIommuInfo& info, u16 device_id,
                                                           bool wait_hw_ready = true);

/// Flush the cached Interrupt Remapping Table for `device_id` across every
/// enabled AMD-Vi IOMMU.
void AmdViFlushAllInterruptTables(u16 device_id, bool wait_hw_ready = true);

/// AMD-Vi MSI & IOAPIC payload helpers targeting a per-device IRT index.
[[nodiscard]] u32 AmdViEncodeMsiAddress(u32 apic_base = kAmdViMsiBaseAddr);
[[nodiscard]] u32 AmdViEncodeMsiDataForIrte(u16 irte_index);
[[nodiscard]] u64 AmdViEncodeIoapicRteForIrte(u16 irte_index, bool level_trigger = false, bool active_low = false,
                                              bool masked = false);

enum class AmdViIrteMode : u8
{
    Legacy4B = 0u,
    Ga16B = 1u,
};

/// Fixed-capacity freestanding manager for a per-device AMD-Vi Interrupt
/// Remapping Table (4-byte legacy or 16-byte GA/x2APIC mode), with DTE config
/// generation, `INVALIDATE_INTERRUPT_TABLE` command building, and MSI vector
/// remapping lookup.
class AmdViIntrRemapTable
{
  public:
    static constexpr u32 kBitmapWords = kAmdViMaxManagedIrteEntries / 64u;

    ::duetos::core::Result<void> Init4B(u32* entries_virt, u64 table_phys, u32 num_entries, u16 device_id);
    ::duetos::core::Result<void> Init16B(AmdViIrte16B* entries_virt, u64 table_phys, u32 num_entries, u16 device_id);
    void Reset();

    [[nodiscard]] ::duetos::core::Result<u16> AllocSlot();
    /// Claim the specific free slot `index` (BadState if already allocated).
    ::duetos::core::Result<void> ReserveSlot(u16 index);
    [[nodiscard]] ::duetos::core::Result<u16> AllocContiguous(u32 count);
    ::duetos::core::Result<void> ProgramSlot(u16 index, const AmdViIrteConfig& cfg);
    [[nodiscard]] ::duetos::core::Result<u16> AllocAndProgram(const AmdViIrteConfig& cfg);
    ::duetos::core::Result<void> FreeSlot(u16 index);
    [[nodiscard]] ::duetos::core::Result<AmdViIrteConfig> ReadSlot(u16 index) const;

    [[nodiscard]] AmdViDteIntRemapConfig MakeDteConfig(bool enable_remap = true, bool ignore_unmapped = false) const;
    ::duetos::core::Result<void> ProgramDte(amdvi::AmdViDte* dte, bool enable_remap = true,
                                            bool ignore_unmapped = false) const;
    [[nodiscard]] ::duetos::core::Result<AmdViIrteConfig> LookupMsiVector(u32 msi_addr_lo, u32 msi_data) const;
    [[nodiscard]] amdvi::AmdViCommand MakeInvalidateCommand() const;

    [[nodiscard]] bool Initialized() const { return initialized_; }
    [[nodiscard]] AmdViIrteMode Mode() const { return mode_; }
    [[nodiscard]] u16 DeviceId() const { return device_id_; }
    [[nodiscard]] u32 Capacity() const { return capacity_; }
    [[nodiscard]] u8 IntTabLen() const { return int_tab_len_; }
    [[nodiscard]] u32 AllocatedCount() const { return allocated_count_; }
    [[nodiscard]] bool IsAllocated(u16 index) const;
    [[nodiscard]] u64 TablePhys() const { return table_phys_; }

  private:
    ::duetos::core::Result<void> InitCommon(u64 table_phys, u32 num_entries, u16 device_id, AmdViIrteMode mode);

    u32* entries_4b_ = nullptr;
    AmdViIrte16B* entries_16b_ = nullptr;
    u64 table_phys_ = 0ULL;
    u32 capacity_ = 0u;
    u32 allocated_count_ = 0u;
    u16 device_id_ = 0u;
    u8 int_tab_len_ = 0u;
    AmdViIrteMode mode_ = AmdViIrteMode::Legacy4B;
    bool initialized_ = false;
    u64 alloc_bitmap_[kBitmapWords]{};
};

/// Validate whether an AMD-Vi unit supports Interrupt Remapping (and optionally
/// x2APIC `EFR.XTSup` and 128-bit Guest APIC IRTEs `EFR.GASup`).
[[nodiscard]] bool AmdViInterruptRemapReady(const AmdViIommuInfo& info, bool require_x2apic = false,
                                            bool require_16b_ga = false);

/// Activate per-device Interrupt Remapping on one AMD-Vi unit + caller-supplied
/// Device Table and `AmdViIntrRemapTable` storage:
///   1. Checks `AmdViInterruptRemapReady` (fails closed with `Unsupported` and
///      ZERO DTE / command-ring writes when unsupported).
///   2. Initializes `out_table`, programs `dte_table[device_id]` Qword 2
///      (`IV`/`IntTabLen`/`IntTableRootPtr`/`IntCtl=Remap`), preserving DMA
///      translation Qwords 0/1.
///   3. Enqueues `INVALIDATE_DEVTAB_ENTRY` + `INVALIDATE_INTERRUPT_TABLE` +
///      `COMPLETION_WAIT` on `info`'s Command Buffer ring.
/// On failure after the DTE was written, the DTE is restored and
/// `INVALIDATE_DEVTAB_ENTRY` + `INVALIDATE_INTERRUPT_TABLE` + `COMPLETION_WAIT`
/// are re-issued so the IOMMU drops any cached copy of the new DTE / IRTEs.
/// `irt_quiesced_out` (optional) reports whether the caller may free
/// `irt_phys`: true when the hardware provably no longer references it (DTE
/// never written, or restored and re-invalidated successfully), false when
/// the frame must be quarantined. Undefined on success.
::duetos::core::Result<void> AmdViEnableIntrRemapForDeviceWithOps(AmdViIommuInfo& info, amdvi::AmdViDte* dte_table,
                                                                  u32 dte_entries, u16 device_id, void* irt_virt,
                                                                  u64 irt_phys, u32 num_entries, bool use_16b_ga,
                                                                  bool require_x2apic, AmdViIntrRemapTable* out_table,
                                                                  bool wait_hw_ready = true,
                                                                  bool* irt_quiesced_out = nullptr);

/// Allocate/initialize a per-device `AmdViIntrRemapTable`, program its DTE
/// (`IV`/`IntTabLen`/`IntTableRootPtr`), issue `INVALIDATE_DEVTAB_ENTRY` +
/// `INVALIDATE_INTERRUPT_TABLE` + `COMPLETION_WAIT`, and attach it to the
/// unified facade. Strictly fail-closed when IR is unsupported. Multi-unit:
/// if any unit fails, the DTE is restored and re-invalidated on every unit
/// that received a command (including the failing one); the IRT frame is
/// freed only if all of those succeed, otherwise it is deliberately leaked
/// (quarantined, logged, counted by `AmdViQuarantinedIrtFrameCount`).
::duetos::core::Result<void> AmdViEnableIntrRemapForDevice(u16 device_id, u32 num_entries = kAmdViDefaultIrteEntries,
                                                           bool wait_hw_ready = true);

/// Boot-time AMD-Vi Interrupt Remapping activation (`iommu=intremap` opt-in).
/// Strictly fail-closed with `ErrorCode::Unsupported` when IR is unsupported.
/// Programs a per-device IRT for the IOMMU's own DeviceID, then one per MADT
/// IOAPIC that has an IVRS special-device (type 0x48, variety 1) entry, and
/// installs AmdViIoapicRteRemapHook as the IOAPIC RTE hook so every routed
/// pin is translated (mask, program IRTE + invalidate, unmask). HPET timers
/// raise no interrupts in this kernel (counter only, see arch/x86_64/hpet.h),
/// so HPET needs no coverage. Coverage of EVERY IOAPIC makes
/// `AmdViIntrRemapActive()` true; otherwise (IVRS lacks an IOAPIC entry, or
/// enabling its IRT failed) the result is PARTIAL: `AmdViIntrRemapPartial()`
/// is true and uncovered IOAPICs keep compatibility delivery.
::duetos::core::Result<void> AmdViEnableIntrRemapAtBoot(bool wait_hw_ready = true);

/// True iff AMD-Vi Interrupt Remapping covers every interrupt source the
/// kernel routes (every MADT IOAPIC; HPET raises none).
bool AmdViIntrRemapActive();

/// True iff at least one per-device AMD-Vi IRT is live but not every
/// IOAPIC is covered.
bool AmdViIntrRemapPartial();

/// Number of IRT frames deliberately leaked because a rollback could not
/// prove the IOMMU had dropped every cached reference to them.
u32 AmdViQuarantinedIrtFrameCount();

/// Inspect live per-device AMD-Vi Interrupt Remapping tables created by
/// `AmdViEnableIntrRemapForDevice` / `AmdViEnableIntrRemapAtBoot`.
u32 AmdViLiveIntrRemapTableCount();
AmdViIntrRemapTable* AmdViLiveIntrRemapTableAt(u32 index);

/// Match an IOAPIC or HPET handle against decoded IVHD SpecialDevice entries.
[[nodiscard]] bool AmdViMatchSpecialDeviceId(const IvrsSpecialDevice* devices, u32 count,
                                             IvrsSpecialDeviceVariety variety, u8 handle, u16* out_source_devid);

/// Maximum IOAPIC redirection entries tracked per remapped IOAPIC (the IOAPIC
/// version register's MaxRedirEntry is 8 bits, so at most 256 pins).
inline constexpr u32 kAmdViIoapicMaxPins = 256u;
/// Maximum IOAPICs this driver remaps (>= acpi::kMaxIoapics).
inline constexpr u32 kAmdViMaxRemappedIoapics = 8u;

/// AMD-Vi remapping state for one IOAPIC. The IOMMU identifies the IOAPIC by
/// the DeviceID of its IVHD special-device entry (type 0x48, variety 1,
/// handle = IOAPIC ID). The IOAPIC's interrupt message carries
/// data[10:0] = (RTE delivery mode << 8) | RTE vector, and AMD-Vi uses it as
/// the IRT index (Linux drivers/iommu/amd/iommu.c fill_msi_msg(): data =
/// index; QEMU hw/i386/amd_iommu.c amdvi_get_irte(): offset = data & 0x7ff).
/// This driver programs index = vector with RTE delivery mode Fixed, so the
/// RTE vector still equals the delivered vector and the LAPIC broadcast EOI
/// keeps matching it for level-triggered pins; the real delivery type
/// (fixed / arbitrated), destination mode and destination live in the IRTE.
/// Plain data; `table` is not owned (it lives in the driver's live-table
/// array). Mutated only under the driver's IOAPIC-remap lock.
struct AmdViIoapicRemap
{
    bool active = false;
    u8 ioapic_id = 0u;
    u16 device_id = 0u;
    AmdViIntrRemapTable* table = nullptr;
    u8 pin_vector[kAmdViIoapicMaxPins]{}; // vector (= IRT index) each pin uses; 0 = none
};

/// Pure translation of one compatibility-format IOAPIC RTE (`compat_rte`, as
/// IoApicRoute would program it) for a remapped IOAPIC: programs IRTE[vector]
/// in `st.table` (remap_en, int_type fixed/arbitrated, DM, 8-bit destination,
/// vector; RqEoi clear as in Linux irte_prepare()) and writes the RTE to
/// program instead (delivery mode and destination-mode bits cleared so the
/// index is exactly the vector) to `*out_rte`. Errors, with no state change:
///   InvalidArgument -- inactive state, pin >= kAmdViIoapicMaxPins, null
///                      out_rte, or vector < 0x10;
///   Unsupported     -- delivery mode other than Fixed / LowestPriority (SMI,
///                      NMI, INIT and ExtINT bypass the IRT; DTE pass bits
///                      govern them);
///   Busy            -- the vector's slot is shared with another pin whose
///                      IRTE differs, or is owned by a non-IOAPIC allocation.
/// Frees the pin's previous slot when no other pin uses it. Does NOT issue
/// INVALIDATE_INTERRUPT_TABLE: the caller must, before unmasking the pin.
::duetos::core::Result<void> AmdViTranslateIoapicRte(AmdViIoapicRemap& st, u32 pin, u64 compat_rte, u64* out_rte);

/// Boot-time IOAPIC coverage: for each `ioapic_ids[i]`, look up its IVRS
/// special-device DeviceID in `specials`, enable a per-device IRT on it
/// (AmdViEnableIntrRemapForDevice: DTE IV + IntCtl=remap, invalidated) and
/// register it for AmdViIoapicRteRemapHook. IOAPICs without an IVRS entry,
/// or whose IRT cannot be enabled, stay on the compatibility path (DTE IV=0
/// forwards their interrupts unremapped). Returns the number covered.
u32 AmdViEnableIoapicRemapWithIds(const u8* ioapic_ids, u32 ioapic_count, const IvrsSpecialDevice* specials,
                                  u32 special_count, bool wait_hw_ready = true);

/// IOAPIC RTE hook (arch::IoApicRteRemapHook signature). Covered IOAPIC:
/// AmdViTranslateIoapicRte + INVALIDATE_INTERRUPT_TABLE (+ completion wait)
/// on every enabled unit; returns false (pin stays masked) on any failure.
/// Uncovered IOAPIC: passes `compat_rte` through unchanged. Serialised by an
/// IRQ-safe lock; may be called from any CPU.
bool AmdViIoapicRteRemapHook(u8 ioapic_id, u32 pin, u64 compat_rte, u64* out_rte);

/// Number of IOAPICs currently covered by AMD-Vi remapping.
u32 AmdViRemappedIoapicCount();

/// Boot-time self-test. Emits `[amdvi-selftest] PASS`.
void AmdViSelfTest();

#if defined(DUETOS_HOST_TEST)
void AmdViResetForHostTest();
bool AmdViRegisterFakeIommuForHostTest(const AmdViIommuInfo& info);
void AmdViEventIrqResetForHostTest();
u32 AmdViDeferredEventCountForHostTest();
void AmdViAttachHostDteTableForHostTest(amdvi::AmdViDte* dte_table, u32 dte_entries);
#endif

} // namespace duetos::drivers::iommu
