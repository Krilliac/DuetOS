#pragma once

#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — Intel VT-d IOMMU register access, capability decode, safe enable/re-init,
 * context/IOTLB invalidation, fault-IRQ handling, and Interrupt Remapping builders.
 *
 * Reads each DRHD's MMIO register window (mapped via mm::MapMmio)
 * and decodes the Version / Capability / Extended Capability
 * registers into a typed VtdIommuInfo.
 *
 * Context: kernel. VtdInit runs once after DmarInit() — needs the
 * DRHD list to know which register windows to map.
 */

namespace duetos::drivers::iommu
{

// Additional VT-d register offsets & invalidation bitfields (Intel VT-d §10.4).
inline constexpr u32 kVtdRegIqh = 0x080u;  // 64-bit Invalidation Queue Head
inline constexpr u32 kVtdRegIqt = 0x088u;  // 64-bit Invalidation Queue Tail
inline constexpr u32 kVtdRegIqa = 0x090u;  // 64-bit Invalidation Queue Address
inline constexpr u32 kVtdRegIrta = 0x0B8u; // 64-bit Interrupt Remapping Table Address
// 64-bit Invalidation Queue Error Record (VT-d rev 4.1 Sec. 11.4.9.9). IQEI
// (bits 3:0) is valid only while FSTS.IQE is set: 0 = info not available,
// 1 = invalid tail pointer, 2 = descriptor fetch error, 3 = invalid
// descriptor type, 4 = reserved field set in a valid type, 5 = invalid
// descriptor width in IQA, 6 = tail not aligned to the descriptor width,
// 7 = invalid RTADDR.TTM.
inline constexpr u32 kVtdRegIqercd = 0x0B0u;
inline constexpr u64 kVtdIqercdIqeiMask = 0xFULL;
inline constexpr u64 kVtdIqeiNotAvailable = 0u;
inline constexpr u64 kVtdIqeiFetchError = 2u;
inline constexpr u64 kVtdIqeiInvalidType = 3u;
inline constexpr u64 kVtdIqeiReservedField = 4u;
inline constexpr u64 kVtdIqaPhysMask = 0x000FFFFFFFFFF000ULL;
inline constexpr u64 kVtdIqaDw256 = 1ULL << 11;
inline constexpr u64 kVtdIqaQs4K = 0ULL; // QS=0 => 2^(0+8) = 256 128-bit descriptors (4 KiB)
inline constexpr u64 kVtdIqPtrMask = 0x000000000007FFF0ULL;
inline constexpr u32 kVtdQiRingEntries = 256u;
inline constexpr u32 kVtdQiRingBytes = 4096u;
inline constexpr u32 kVtdDefaultIrteEntries = 256u; // 256 * 16B = 4 KiB
inline constexpr u32 kVtdQiWaitMagic = 0x56544451u; // "VTDQ"
inline constexpr u64 kVtdIrtaEime = 1ULL << 11;
inline constexpr u64 kVtdIrtaSizeMask = 0xFULL;
inline constexpr u64 kVtdIrtaPhysMask = 0x000FFFFFFFFFF000ULL;

inline constexpr u64 kVtdCcmdCirgDomain = 2ULL << 61;
inline constexpr u64 kVtdCcmdDidMask = 0xFFFFULL;

inline constexpr u64 kVtdIotlbIirgDomain = 2ULL << 60;
inline constexpr u64 kVtdIotlbIirgPage = 3ULL << 60;
inline constexpr u64 kVtdIotlbDidShift = 32u;
inline constexpr u64 kVtdIotlbDw = 1ULL << 48; // Drain Writes
inline constexpr u64 kVtdIotlbDr = 1ULL << 49; // Drain Reads

// DMAR header flag mirrors (kept header-local so vtd.h stays standalone in host tests).
inline constexpr u8 kVtdDmarFlagIntrRemap = 1u << 0;
inline constexpr u8 kVtdDmarFlagX2ApicOptOut = 1u << 1;

// Intel VT-d §5.1.2.2 Remappable MSI/MSI-X Address format bitfields.
inline constexpr u32 kVtdMsiRemapBase = 0xFEE00000U;
inline constexpr u32 kVtdMsiRemapBaseMask = 0xFFF00000U;
inline constexpr u32 kVtdMsiRemapFormatBit = 1U << 4;   // Interrupt Format = 1 (Remappable)
inline constexpr u32 kVtdMsiRemapShvBit = 1U << 3;      // Subhandle Valid (SHV)
inline constexpr u32 kVtdMsiRemapHandleHiBit = 1U << 2; // Handle[15]
inline constexpr u32 kVtdMsiRemapHandleLoShift = 5u;    // Handle[14:0] in bits 19:5
inline constexpr u32 kVtdMsiRemapHandleLoMask = 0x7FFFU;

// Intel VT-d §5.1.5.1 Remappable I/O APIC RTE bitfields.
inline constexpr u64 kVtdIoapicRteHandleHiBit = 1ULL << 11; // Handle[15]
inline constexpr u64 kVtdIoapicRtePolarityLow = 1ULL << 13;
inline constexpr u64 kVtdIoapicRteTriggerLevel = 1ULL << 15;
inline constexpr u64 kVtdIoapicRteMasked = 1ULL << 16;
inline constexpr u64 kVtdIoapicRteRemapFormat = 1ULL << 48; // Format = 1 (Remappable)
inline constexpr u32 kVtdIoapicRteHandleLoShift = 49u;      // Handle[14:0] in bits 63:49
inline constexpr u64 kVtdIoapicRteHandleLoMask = 0x7FFFULL;

// Intel VT-d §9.10.1 Source-ID Qualifier (SQ) constants.
inline constexpr u8 kVtdSqVerifyAll16 = 0u;    // Verify all 16 bits of SID
inline constexpr u8 kVtdSqIgnoreBit2 = 1u;     // Ignore bit 2 (mask 0xFFFB)
inline constexpr u8 kVtdSqIgnoreBits2To1 = 2u; // Ignore bits 2:1 (mask 0xFFF9)
inline constexpr u8 kVtdSqIgnoreBits2To0 = 3u; // Ignore bits 2:0 (mask 0xFFF8)

// Intel VT-d Sec. 6.5.2 Queued Invalidation descriptor constants.
//   Context-cache (type 1) and IOTLB (type 2) descriptors carry the 2-bit
//   granularity in bits 5:4 (1 = global, 2 = domain-selective, 3 = device- /
//   page-selective) and the Domain-ID in bits 31:16. IOTLB descriptors add
//   DW (bit 6) / DR (bit 7) in the low qword and ADDR[63:12] | IH (bit 6) |
//   AM[5:0] in the high qword.
inline constexpr u64 kVtdQiTypeContextCache = 0x1ULL;
inline constexpr u64 kVtdQiTypeIotlb = 0x2ULL;
inline constexpr u64 kVtdQiTypeIecInvalidate = 0x4ULL;
inline constexpr u64 kVtdQiTypeWait = 0x5ULL;
inline constexpr u64 kVtdQiTypeMask = 0xFULL;
inline constexpr u32 kVtdQiGranShift = 4u;
inline constexpr u64 kVtdQiGranMask = 0x3ULL << kVtdQiGranShift;
inline constexpr u32 kVtdQiDidShift = 16u;
inline constexpr u64 kVtdQiIotlbDw = 1ULL << 6;
inline constexpr u64 kVtdQiIotlbDr = 1ULL << 7;
inline constexpr u64 kVtdQiIotlbAmMask = 0x3FULL;
inline constexpr u64 kVtdQiIecGranIndex = 1ULL << 4; // G=1 index-selective, G=0 global
inline constexpr u32 kVtdQiIecImShift = 27u;         // bits 31:27: 5-bit Index Mask (IM)
inline constexpr u64 kVtdQiIecImMask = 0x1FULL;
inline constexpr u32 kVtdQiIecIidxShift = 32u; // bits 47:32: 16-bit Interrupt Index (IIDX)
inline constexpr u64 kVtdQiWaitIf = 1ULL << 4;
inline constexpr u64 kVtdQiWaitSw = 1ULL << 5;
inline constexpr u64 kVtdQiWaitFn = 1ULL << 6;

inline constexpr u32 kVtdMaxManagedIrteEntries = 512u;

struct VtdIommuInfo
{
    u64 register_base_phys; // From DRHD; the physical MMIO base.
    void* register_mmio;    // Mapped virtual address (page-aligned + base offset).
    u16 segment;            // PCI segment number from DRHD.
    u8 drhd_flags;          // DRHD entry flags (INCLUDE_PCI_ALL etc.).

    // Decoded from the Version register.
    u8 version_major;
    u8 version_minor;

    // Raw capability registers, in case a caller needs a bit we
    // haven't decoded yet.
    u64 cap_raw;
    u64 ecap_raw;

    // Decoded from CAP.
    u8 sagaw_mask;           // 5-bit SAGAW field — bit i <-> AGAW value (30/39/48/57/64)
    u8 max_gaw_minus_1;      // MGAW field (physical address width - 1)
    u8 num_fault_records;    // NFR + 1
    u32 fault_record_offset; // FRO * 16
    bool caching_mode;       // CM bit
    bool plmr_supported;     // Protected Low Memory Region
    bool phmr_supported;     // Protected High Memory Region
    bool sllps_2m_supported; // Second-level 2 MiB pages
    bool sllps_1g_supported; // Second-level 1 GiB pages
    bool fl5lp_supported;    // First-level 5-level paging

    // Decoded from ECAP.
    bool coherency;            // C
    bool queued_invalidation;  // QI
    bool device_tlb;           // DT
    bool intr_remap;           // IR
    bool extended_intr_mode;   // EIM
    bool pass_through;         // PT
    bool snoop_control;        // SC
    u32 iotlb_register_offset; // IRO * 16
};

/// Intel VT-d 128-bit Interrupt Remapping Table Entry (IRTE, §9.10.1 Remapped Mode).
struct alignas(16) VtdIrte
{
    u64 lo = 0;
    u64 hi = 0;
};
static_assert(sizeof(VtdIrte) == 16, "VT-d IRTE must be exactly 128 bits (16 bytes)");

enum class VtdIrteDeliveryMode : u8
{
    Fixed = 0u,
    LowestPriority = 1u,
    Smi = 2u,
    Nmi = 4u,
    Init = 5u,
    ExtInt = 7u,
};

enum class VtdIrteSvt : u8
{
    None = 0u,     // No source-ID verification
    ExactSid = 1u, // Verify SID using SQ mask
    BusRange = 2u, // Verify bus within [SID[15:8], SID[7:0]]
};

struct VtdIrteConfig
{
    bool present = true;
    bool fpd = false;
    bool logical_dest = false;  // DM: 0=physical, 1=logical
    bool redir_hint = false;    // RH
    bool level_trigger = false; // TM: 0=edge, 1=level
    VtdIrteDeliveryMode delivery_mode = VtdIrteDeliveryMode::Fixed;
    u8 vector = 0;
    u32 dest_apic_id = 0; // 8-bit xAPIC ID when !x2apic; 32-bit x2APIC ID when x2apic
    bool x2apic = false;
    u16 source_id = 0; // PCI BDF or IOAPIC/HPET Source ID
    u8 sq = 0;         // 2-bit Source-ID Qualifier
    VtdIrteSvt svt = VtdIrteSvt::ExactSid;
};

/// Map each DRHD's MMIO window and decode its capability
/// registers. Idempotent. No-op if DmarPresent() is false.
///
/// Emits `[vtd] iommu[i] base=... ver=Major.Minor cap=... ecap=...`
/// for every successfully decoded IOMMU, and
/// `[vtd] iommu[i] map failed` for any that couldn't be mapped.
void VtdInit();

/// True if at least one IOMMU was discovered + mapped.
bool VtdAvailable();

/// Number of IOMMU register windows successfully decoded.
u32 VtdIommuCount();

/// Get the i-th IOMMU's info. Returns nullptr if out of range or
/// VtdAvailable() is false.
const VtdIommuInfo* VtdGetIommu(u32 index);

/// Aggregate capability helpers across all discovered VT-d units.
bool VtdAllIommusSupportPassthrough();
u8 VtdCommonSagawMask();
bool VtdAllIommusSupport1G();
bool VtdAllIommusSupport2M();

/// Boot-time self-test. Synthesises a 4 KiB register window in
/// stack memory + decodes it through the same path VtdInit uses
/// + asserts every field round-trips. Saves/restores live cached
/// state so re-runs are idempotent. Emits `[vtd-selftest] PASS`.
void VtdSelfTest();

/// True iff the kernel was built with DUETOS_IOMMU_ENABLE=1.
bool VtdEnableRequested();

/// Disable translation cleanly on a single VT-d MMIO window (performing RWBF
/// flush when CAP.RWBF=1 and clearing GCMD.TE until GSTS.TES clears).
::duetos::core::Result<void> VtdDisableTranslationOnMmio(const VtdIommuInfo& info, bool wait_hw_ready = true);

/// Program one VT-d MMIO window with `root_table_phys`, invalidate context
/// cache + IOTLB, flip GCMD.TE, and arm the primary fault IRQ.
/// Safely handles BIOS-pre-enabled boards: if GSTS.TES is already set with a
/// DIFFERENT root table, cleanly disables translation before reprogramming.
/// If GSTS.TES is already set with the SAME root table, arms fault IRQ and
/// returns Ok idempotently.
::duetos::core::Result<void> VtdProgramOneMmio(const VtdIommuInfo& info, u64 root_table_phys, u32 bsp_apic_id,
                                               u8 fault_vector, bool wait_hw_ready = true,
                                               bool* disabled_preenabled_out = nullptr);

/// Issue a global or domain-selective Context Cache invalidation on one MMIO
/// window through the register interface (CCMD_REG). Returns `BadState` with
/// zero writes when GSTS.QIES is set: VT-d forbids register-based
/// invalidation while Queued Invalidation is enabled.
::duetos::core::Result<void> VtdInvalidateContextCacheOnMmio(const VtdIommuInfo& info, u16 domain_id, bool global,
                                                             bool wait_hw_ready = true);

/// Issue a global, domain-selective, or page-selective IOTLB invalidation on
/// one MMIO window through the register interface (IOTLB_REG). Returns
/// `BadState` with zero writes when GSTS.QIES is set.
::duetos::core::Result<void> VtdInvalidateIotlbOnMmio(const VtdIommuInfo& info, u16 domain_id, u64 iova,
                                                      u8 addr_mask_order, bool global, bool wait_hw_ready = true);

/// Flush IOTLB (and optionally context cache) for `domain_id` across every
/// discovered VT-d IOMMU whose translation is currently active. Per unit, the
/// invalidation goes through the invalidation queue (context-cache / IOTLB
/// descriptor + wait descriptor, under that unit's lock) once QI is enabled on
/// it, and through CCMD/IOTLB registers otherwise (domain-selective, or global
/// when CAP.CM is set). Every unit is attempted; the first error is returned
/// (`Timeout` on a bounded-wait expiry, `IoError` on FSTS.IQE, `BadState`
/// when QI is enabled on a ring this driver does not own, `Busy` when the
/// queue is full and `wait_hw_ready` is false).
[[nodiscard]] ::duetos::core::Result<void> VtdFlushAllIommusDomain(u16 domain_id, bool inv_context,
                                                                   bool wait_hw_ready = true);

/// Index-selective Interrupt Entry Cache invalidation (IEC descriptor + wait
/// descriptor through the invalidation queue) for IRTE `index` and
/// 2^`index_mask` - 1 following entries, on every unit where QI runs on this
/// driver's ring (units without it cannot have IR active). Call after every
/// IRTE program / clear. Same error contract as VtdFlushAllIommusDomain.
[[nodiscard]] ::duetos::core::Result<void> VtdInvalidateIecAll(u16 index, u8 index_mask = 0u,
                                                               bool wait_hw_ready = true);

/// Program every discovered IOMMU with the page tables built by VtdPagingInit,
/// safely disabling any BIOS-pre-enabled translation first, invalidate context
/// cache + IOTLB, then flip GCMD.TE to turn translation on.
::duetos::core::Result<void> VtdProgramAndEnable();

/// Intel VT-d 128-bit Queued Invalidation (QI) descriptor (§6.5.2).
struct alignas(16) VtdQiDescriptor
{
    u64 lo = 0;
    u64 hi = 0;
};
static_assert(sizeof(VtdQiDescriptor) == 16, "VT-d QI descriptor must be exactly 128 bits (16 bytes)");

/// Pure VT-d Interrupt Remapping Table Entry (IRTE) encoder & decoder (§9.10.1).
[[nodiscard]] VtdIrte EncodeVtdIrte(const VtdIrteConfig& cfg);
[[nodiscard]] VtdIrteConfig DecodeVtdIrte(const VtdIrte& irte, bool x2apic);

/// Pure builder for the 64-bit `IRTA_REG` (offset 0x0B8, §10.4.29).
/// Validates 4 KiB alignment, 52-bit physical bound, and power-of-two
/// `num_entries` in `[2, 65536]`.
[[nodiscard]] ::duetos::core::Result<u64> VtdComputeIrtaReg(u64 table_phys, u32 num_entries, bool enable_x2apic_eime);

/// Program `IRTA_REG` and pulse `GCMD.SIRTP` on one VT-d MMIO window (does not
/// flip `GCMD.IRE` so callers can invalidate IEC before enabling remapping).
::duetos::core::Result<void> VtdProgramIrtaOnMmio(const VtdIommuInfo& info, u64 table_phys, u32 num_entries,
                                                  bool enable_x2apic_eime, bool wait_hw_ready = true);

/// Hardware programming parameters for live VT-d Interrupt Remapping activation
/// (`VtdProgramIntrRemapOnMmio`).
struct VtdIntrRemapHwConfig
{
    u64 irt_phys = 0;                         // 4 KiB-aligned physical address of IRT
    u32 irt_entries = kVtdDefaultIrteEntries; // Power-of-two entries (256 = 4 KiB)
    bool enable_x2apic_eime = false;          // IRTA.EIME (requires ECAP.EIM=1; blocks CFI)
    bool allow_compat_format = true;          // Assert GCMD.CFI when !enable_x2apic_eime
    u64 iq_phys = 0;                          // 4 KiB-aligned physical address of 256-entry QI ring
    VtdQiDescriptor* iq_virt = nullptr;       // Virtual pointer to 256-entry QI ring
    u64 qi_status_phys = 0;                   // Optional 4-byte-aligned phys addr for QI Wait SW
    volatile u32* qi_status_virt = nullptr;   // Optional virtual pointer for QI Wait SW
};

/// Program and activate live VT-d Interrupt Remapping on one MMIO window:
///   1. Validates `ECAP.IR` + `ECAP.QI` (and `ECAP.EIM` if EIME requested);
///      fails closed with `ErrorCode::Unsupported` and ZERO IRTA/GCMD writes
///      when unsupported.
///   2. Programs `IRTA_REG`, asserts `GCMD.SIRTP`, polls `GSTS.IRTPS`.
///   3. Enables Queued Invalidation (reprogramming `IQA_REG` if not yet on our
///      ring), enqueues a global IEC invalidation (+ Wait descriptor when
///      `qi_status_virt` is supplied), and rings `IQT_REG`.
///   4. Asserts `GCMD.IRE`, polls `GSTS.IRES` (and `GCMD.CFI` / `GSTS.CFIS`
///      when `allow_compat_format && !enable_x2apic_eime`).
::duetos::core::Result<void> VtdProgramIntrRemapOnMmio(const VtdIommuInfo& info, const VtdIntrRemapHwConfig& cfg,
                                                       bool wait_hw_ready = true);

/// Allocate/initialize the live 4 KiB 256-entry VT-d Interrupt Remapping Table
/// and per-IOMMU QI rings, activate IR on every discovered VT-d unit via
/// `VtdProgramIntrRemapOnMmio`, and attach the table to the unified facade.
/// Fails closed with `ErrorCode::Unsupported` and ZERO IRTA/GCMD.IRE writes if
/// any unit lacks `ECAP.IR` or `ECAP.QI`. All-or-nothing: if unit i fails,
/// units 0..i (including i) get GCMD.IRE/CFI cleared, IRTA_REG restored, and
/// QIE restored to its pre-call state (a displaced firmware QI ring is left
/// disabled), and the live flag is cleared. On success QI stays enabled on
/// every unit and all later invalidations for it are queued.
::duetos::core::Result<void> VtdEnableIntrRemapAll(bool wait_hw_ready = true);

/// True iff `VtdEnableIntrRemapAll` succeeded and live VT-d IR is active.
bool VtdIntrRemapActive();

class VtdIntrRemapTable;

/// Return the live `VtdIntrRemapTable` initialized by `VtdEnableIntrRemapAll`,
/// or nullptr if VT-d IR is not active.
VtdIntrRemapTable* VtdLiveIntrRemapTable();

/// Validate whether a VT-d unit + DMAR header flags satisfy Interrupt Remapping
/// requirements (`ECAP.IR`, `ECAP.QI`, DMAR `INTR_REMAP`, and optionally `ECAP.EIM`
/// + no `X2APIC_OPT_OUT` for x2APIC mode).
[[nodiscard]] bool VtdInterruptRemapReady(const VtdIommuInfo& info, u8 dmar_header_flags = kVtdDmarFlagIntrRemap,
                                          bool require_x2apic = false);

/// Encode/decode VT-d Remappable Format MSI/MSI-X Address & Data (§5.1.2.2):
///   Addr = 0xFEE00000 | (handle[14:0] << 5) | (1 << 4) | (shv << 3) | (handle[15] << 2)
///   Data = subhandle[15:0] (0 when SHV=0).
[[nodiscard]] u32 VtdEncodeRemappableMsiAddress(u16 handle, bool shv = false);
[[nodiscard]] u32 VtdEncodeRemappableMsiData(u16 subhandle = 0u);
[[nodiscard]] bool VtdDecodeRemappableMsiAddress(u32 addr_lo, u16* out_handle, bool* out_shv = nullptr);

/// Encode/decode VT-d Remappable Format 64-bit I/O APIC RTE (§5.1.5.1):
///   bits 63:49 = handle[14:0], bit 48 = 1 (remappable), bit 11 = handle[15],
///   bits 7:0 = vector, bit 13 = active_low, bit 15 = level_trigger, bit 16 = masked.
[[nodiscard]] u64 VtdEncodeRemappableIoapicRte(u16 handle, u8 vector, bool level_trigger = false,
                                               bool active_low = false, bool masked = false);
[[nodiscard]] bool VtdDecodeRemappableIoapicRte(u64 rte, u16* out_handle, u8* out_vector = nullptr,
                                                bool* out_level_trigger = nullptr, bool* out_active_low = nullptr,
                                                bool* out_masked = nullptr);

/// Verify a requester Source-ID against an IRTE's `SVT`, `SID`, and `SQ` fields
/// per Intel VT-d Spec §5.1.4.
[[nodiscard]] bool VtdValidateIrteSourceId(const VtdIrteConfig& cfg, u16 requester_sid);

/// Build a 128-bit VT-d Interrupt Entry Cache (IEC) Invalidation Descriptor (§6.5.2.5).
[[nodiscard]] VtdQiDescriptor VtdMakeIecInvalidateDesc(bool global, u16 index = 0u, u8 index_mask = 0u);

/// Build a 128-bit VT-d Invalidation Wait Descriptor (§6.5.2.6).
[[nodiscard]] VtdQiDescriptor VtdMakeQiWaitDesc(u64 status_addr_phys, u32 status_data, bool status_write = true,
                                                bool interrupt_flag = false, bool fence = true);

/// Queued-invalidation granularity (descriptor bits 5:4, Intel VT-d Sec. 6.5.2.1-2).
enum class VtdQiGranularity : u8
{
    Global = 1u,
    Domain = 2u,
    DeviceOrPage = 3u, // device-selective (context cache) / page-selective-within-domain (IOTLB)
};

/// Build a 128-bit Context-cache Invalidate Descriptor (type 1, Sec. 6.5.2.1).
/// `Global` ignores `domain_id`; `DeviceOrPage` additionally encodes
/// `source_id` (bits 47:32) and `function_mask` (bits 49:48).
[[nodiscard]] VtdQiDescriptor VtdMakeContextCacheInvalidateDesc(VtdQiGranularity gran, u16 domain_id,
                                                                u16 source_id = 0u, u8 function_mask = 0u);

/// Build a 128-bit IOTLB Invalidate Descriptor (type 2, Sec. 6.5.2.2). `drain_reads`
/// / `drain_writes` must only be set when CAP.DRD / CAP.DWD advertise them.
/// For `DeviceOrPage`, `iova` is page-aligned and `addr_mask_order` (AM) is the
/// log2 page count; both are ignored for `Global` / `Domain`.
[[nodiscard]] VtdQiDescriptor VtdMakeIotlbInvalidateDesc(VtdQiGranularity gran, u16 domain_id, bool drain_reads,
                                                         bool drain_writes, u64 iova = 0ULL, u8 addr_mask_order = 0u);

/// One legacy-mode context-entry transition, recorded by the domain-assign
/// path so the caller can issue the invalidations VT-d rev 4.1 Sec. 6.5.3.3
/// Table 25 requires. Plain value type; no ownership.
struct VtdContextChange
{
    u16 source_id = 0;               // bus:dev.fn of the modified context entry
    u16 old_domain_id = 0;           // DID before the change (meaningful when old_present)
    u16 new_domain_id = 0;           // DID written by the change
    bool old_present = false;        // entry was present (P=1) before the change
    bool root_entry_changed = false; // Root[bus] was repointed (per-bus context-table split)
};

/// Pure builder for the invalidation sequence of `change` (all context-cache
/// descriptors first, then IOTLB, as Table 25 requires the IOTLB flush to
/// follow and be at least as coarse as the context-cache flush):
///   root entry changed or CAP.CM=1 -> global CC + global IOTLB
///     (Table 25 "Changes to a root-table entry"; under CM the transient
///     not-present entry may have been cached tagged DID 0, Sec. 6.2.1);
///   else, old entry present -> device-selective CC on the OLD DID + SID and
///     domain-selective IOTLB on the old DID (Table 25 "Changes to a
///     context-table entry": the cached entry is tagged with the old DID, so
///     a flush on the new DID cannot reach it);
///   plus, when the DID changes, domain-selective CC + IOTLB on the new DID
///     (Table 25 "Re-use Domain-ID in a context-table entry").
/// Writes at most 4 descriptors to `out` (`cap` >= 4) and returns the count,
/// or 0 when `out` is null / too small.
[[nodiscard]] u32 VtdBuildContextChangeDescs(const VtdContextChange& change, bool caching_mode, bool drain_reads,
                                             bool drain_writes, VtdQiDescriptor* out, u32 cap);

/// Device-selective context-cache invalidation through CCMD_REG (CIRG=11b,
/// DID 15:0, SID 31:16, FM 33:32; layout as Linux DMA_CCMD_SID/DMA_CCMD_FM).
/// Same QIES refusal (`BadState`) as VtdInvalidateContextCacheOnMmio.
::duetos::core::Result<void> VtdInvalidateContextCacheDeviceOnMmio(const VtdIommuInfo& info, u16 domain_id,
                                                                   u16 source_id, u8 function_mask,
                                                                   bool wait_hw_ready = true);

/// Issue VtdBuildContextChangeDescs(change) on every unit whose translation is
/// enabled: queued (one submission + wait) when QI is live on our ring,
/// through CCMD/IOTLB registers otherwise. Every unit is attempted; the first
/// error is returned (same codes as VtdFlushAllIommusDomain).
[[nodiscard]] ::duetos::core::Result<void> VtdFlushContextChangeAllIommus(const VtdContextChange& change,
                                                                          bool wait_hw_ready = true);

/// Fixed-capacity freestanding manager for a VT-d Interrupt Remapping Table
/// (`entries[0..capacity)`), tracking IRTE slot allocation, programming,
/// teardown, IRTA_REG encoding, and IEC invalidation descriptors.
class VtdIntrRemapTable
{
  public:
    static constexpr u32 kBitmapWords = kVtdMaxManagedIrteEntries / 64u;

    ::duetos::core::Result<void> Init(VtdIrte* entries_virt, u64 table_phys, u32 num_entries, bool x2apic_eime);
    void Reset();

    [[nodiscard]] ::duetos::core::Result<u16> AllocSlot();
    [[nodiscard]] ::duetos::core::Result<u16> AllocContiguous(u32 count);
    ::duetos::core::Result<void> ProgramSlot(u16 handle, const VtdIrteConfig& cfg);
    [[nodiscard]] ::duetos::core::Result<u16> AllocAndProgram(const VtdIrteConfig& cfg);
    ::duetos::core::Result<void> FreeSlot(u16 handle);
    [[nodiscard]] ::duetos::core::Result<VtdIrteConfig> ReadSlot(u16 handle) const;

    [[nodiscard]] VtdQiDescriptor MakeSlotInvalidateDesc(u16 handle, u8 index_mask = 0u) const;
    [[nodiscard]] VtdQiDescriptor MakeGlobalInvalidateDesc() const;

    [[nodiscard]] bool Initialized() const { return initialized_; }
    [[nodiscard]] u32 Capacity() const { return capacity_; }
    [[nodiscard]] u32 AllocatedCount() const { return allocated_count_; }
    [[nodiscard]] bool IsAllocated(u16 handle) const;
    [[nodiscard]] u64 IrtaReg() const { return irta_reg_; }
    [[nodiscard]] u64 TablePhys() const { return table_phys_; }
    [[nodiscard]] bool IsX2Apic() const { return x2apic_eime_; }

  private:
    VtdIrte* entries_ = nullptr;
    u64 table_phys_ = 0ULL;
    u64 irta_reg_ = 0ULL;
    u32 capacity_ = 0u;
    u32 allocated_count_ = 0u;
    bool x2apic_eime_ = false;
    bool initialized_ = false;
    u64 alloc_bitmap_[kBitmapWords]{};
};

/// Default IDT vector for VT-d primary DMA fault interrupts.
/// Resides in the dispatched MSI-X band [48, 239] (see `traps.cpp`), clear of
/// legacy ISA IRQs (32..47), syscall (0x80), and kernel IPIs (0xF7..0xFA).
inline constexpr u8 kVtdFaultIrqVector = 0x58;

/// A decoded VT-d primary fault record (FRCD): which device (SID) tried
/// to touch which address, and why (reason).
struct VtdFaultRecord
{
    bool valid; // F bit — the record holds a real fault
    u8 reason;  // Fault Reason code
    u16 sid;    // Source ID (bus/dev/func) of the faulting device
    u64 addr;   // Faulting address (page-aligned)
    bool write; // FRCD T bit (bit 126) clear: the faulting request was a write
};

/// Receiver for every decoded valid fault record. Must be IRQ-safe
/// (no allocation, no sleeping lock): it runs inside VtdHandleFaultIrq.
using VtdFaultSink = void (*)(u16 sid, u64 addr, u8 reason, bool write);

/// Register (or clear with nullptr) the fault sink. drivers/iommu/iommu.cpp
/// installs its fault ring here; vtd.cpp keeps no link dependency on it.
void VtdSetFaultSink(VtdFaultSink sink);

/// Diagnostic snapshot of VT-d fault interrupt delivery and record draining.
struct VtdFaultStats
{
    u64 irq_count;
    u64 faults_drained;
    u64 overflows;
    VtdFaultRecord last_fault;
    u8 vector;
    bool irq_armed;
};

/// Decode an FRCD low+high 64-bit pair into a VtdFaultRecord. Pure
/// function — exposed for the self-test.
VtdFaultRecord VtdDecodeFault(u64 low, u64 high);

/// Program FEADDR/FEUADDR/FEDATA, clear any sticky FSTS/FRCD state, and
/// unmask FECTL.IM (bit 31 = 0) on a 4 KiB VT-d MMIO register window.
void VtdArmFaultIrqOnMmio(const VtdIommuInfo& info, u32 bsp_apic_id, u8 vector);

/// Drain valid primary fault records and W1C sticky FSTS bits on a single
/// VT-d MMIO window. IRQ-safe (no alloc, no spinlock). Returns the number
/// of valid FRCD entries drained.
u32 VtdDrainFaultsOnMmio(const VtdIommuInfo& info, VtdFaultRecord* last_out, bool* overflow_out, bool log_serial);

/// Register `VtdHandleFaultIrq` on IDT `vector` via `arch::IrqInstall`.
void VtdInstallFaultIrqHandler(u8 vector = kVtdFaultIrqVector);

/// Fault-IRQ drains that may take records from one unit between two
/// VtdFaultPoll calls. The next one sets that unit's FECTL.IM and the
/// handler stops draining it; the poll unmasks and drains it.
inline constexpr u32 kVtdFaultIrqBurstPerPoll = 32u;

/// VT-d primary DMA fault interrupt handler. Allocation-free; takes only
/// IRQ-safe leaf spinlocks. Rate limited per unit (kVtdFaultIrqBurstPerPoll).
void VtdHandleFaultIrq();

/// Times a unit's fault interrupt was masked by the rate limit.
u64 VtdFaultIrqThrottleCount();

/// Read a consistent diagnostic snapshot of VT-d fault-IRQ counters.
VtdFaultStats VtdFaultStatsSnapshot();

/// Read every IOMMU's fault status + fault-record buffer, log any
/// pending DMA fault, and clear it. Opens a new fault-IRQ burst window and
/// unmasks a unit the rate limit masked.
void VtdFaultPoll();

/// Pure-math self-test of the FRCD decode. Emits "[vtd-fault-selftest] PASS".
void VtdFaultSelfTest();

/// Self-test for VT-d FECTL/FEADDR/FEDATA programming, sticky FSTS clear,
/// and IRQ-safe fault drain against a synthetic 4 KiB MMIO window. Emits
/// "[vtd-fault-irq-selftest] PASS".
void VtdFaultIrqSelfTest();

#if defined(DUETOS_HOST_TEST)
void VtdResetForHostTest();
bool VtdRegisterFakeIommuForHostTest(const VtdIommuInfo& info);

/// Host-test fake-hardware hook: called synchronously after every 32/64-bit
/// MMIO register store issued by vtd.cpp (`width_bytes` = 4 or 8), so a test
/// can model GCMD->GSTS acknowledgement and IQT->IQH queue consumption.
/// Pass nullptr to disable. Not thread-safe to change while vtd.cpp runs.
using VtdHostMmioWriteHook = void (*)(void* mmio_base, u32 offset, u64 value, u32 width_bytes);
void VtdSetHostMmioWriteHookForHostTest(VtdHostMmioWriteHook hook);

/// Host-test views of the per-unit invalidation queue owned by vtd.cpp.
VtdQiDescriptor* VtdHostQiRingForHostTest(u32 unit);
volatile u32* VtdHostQiStatusForHostTest(u32 unit);
/// True when vtd.cpp considers QI enabled on its own ring for `unit`.
bool VtdHostQiLiveForHostTest(u32 unit);
/// Lock/unlock g_vtd_unit_locks[unit] from a test thread, to model "another
/// CPU is inside a QI submission" while the fault IRQ path runs.
void VtdHostLockUnitForHostTest(u32 unit);
void VtdHostUnlockUnitForHostTest(u32 unit);
#endif

} // namespace duetos::drivers::iommu
