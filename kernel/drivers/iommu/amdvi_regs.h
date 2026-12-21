#pragma once

#include "util/types.h"

/*
 * DuetOS — AMD-Vi (AMD I/O Virtualization Technology / IOMMU) register
 * layout, Device Table Entry (DTE) encoder/decoder, Command Buffer
 * descriptors, Event Log 128-bit decoder, I/O page-table bit helpers,
 * and IVMD identity-region range builder.
 *
 * Pure freestanding header (host-testable): depends only on util/types.h.
 *
 * Reference: AMD I/O Virtualization Technology (IOMMU) Specification
 * (Rev. 3.06 / 3.07):
 *   - §2.2.2  Device Table Entry (DTE) format (256-bit / 32-byte)
 *   - §2.2.3  I/O Page Tables (3-level / 4-level, PR/FC/IR/IW/NextLevel)
 *   - §2.2.6  Large Page Size encoding (NextLevel = 7)
 *   - §2.4    Command Buffer 128-bit descriptors
 *   - §2.5    Event Log 128-bit event records
 *   - §3.5    MMIO Control, Base, Head/Tail, and Status registers
 *   - §5.2.3  IVMD (I/O Virtualization Memory Definition) entries
 */

namespace duetos::drivers::iommu::amdvi
{

// ---------------------------------------------------------------------------
// MMIO Register Offsets (16 KiB minimum MMIO window covering 0x0000..0x3FFF).
// ---------------------------------------------------------------------------

inline constexpr u32 kMmioWindowBytes = 0x4000u;

namespace reg
{
inline constexpr u32 DeviceTableBase = 0x0000u;   // 64-bit: DevTabBase[51:12] | Size[8:0]
inline constexpr u32 CommandBufferBase = 0x0008u; // 64-bit: ComLen[59:56] | ComBase[51:12]
inline constexpr u32 EventLogBase = 0x0010u;      // 64-bit: EventLen[59:56] | EventBase[51:12]
inline constexpr u32 Control = 0x0018u;           // 64-bit: IOMMU Control Register
inline constexpr u32 ExclusionBase = 0x0020u;     // 64-bit: ExBase[51:12] | Allow[1] | ExEn[0]
inline constexpr u32 ExclusionLimit = 0x0028u;    // 64-bit: ExLimit[51:12]
inline constexpr u32 ExtFeature = 0x0030u;        // 64-bit: Extended Feature Register (EFR)
inline constexpr u32 CmdHead = 0x2000u;           // 64-bit: Command Buffer Head Pointer [18:4]
inline constexpr u32 CmdTail = 0x2008u;           // 64-bit: Command Buffer Tail Pointer [18:4]
inline constexpr u32 EventHead = 0x2010u;         // 64-bit: Event Log Head Pointer [18:4]
inline constexpr u32 EventTail = 0x2018u;         // 64-bit: Event Log Tail Pointer [18:4]
inline constexpr u32 Status = 0x2020u;            // 64-bit: IOMMU Status Register
} // namespace reg

// Mirror kReg* aliases matching vtd_regs.h naming convention.
inline constexpr u32 kRegDeviceTableBase = reg::DeviceTableBase;
inline constexpr u32 kRegCommandBufferBase = reg::CommandBufferBase;
inline constexpr u32 kRegEventLogBase = reg::EventLogBase;
inline constexpr u32 kRegControl = reg::Control;
inline constexpr u32 kRegExclusionBase = reg::ExclusionBase;
inline constexpr u32 kRegExclusionLimit = reg::ExclusionLimit;
inline constexpr u32 kRegExtFeature = reg::ExtFeature;
inline constexpr u32 kRegCmdHead = reg::CmdHead;
inline constexpr u32 kRegCmdTail = reg::CmdTail;
inline constexpr u32 kRegEventHead = reg::EventHead;
inline constexpr u32 kRegEventTail = reg::EventTail;
inline constexpr u32 kRegStatus = reg::Status;

// Physical address mask for 4 KiB-aligned 52-bit addresses (bits 51:12).
inline constexpr u64 kPhysAddrMask = 0x000FFFFFFFFFF000ULL;
inline constexpr u64 kPageBytes = 4096ULL;
inline constexpr u64 kMiB2 = 2ULL * 1024ULL * 1024ULL;
inline constexpr u64 kGiB = 1ULL << 30;

// ---------------------------------------------------------------------------
// Control Register (offset 0x0018) bits — AMD IOMMU Spec §3.5.4.
// ---------------------------------------------------------------------------

inline constexpr u64 kCtrlIommuEn = 1ULL << 0;      // IOMMU Enable
inline constexpr u64 kCtrlHtTunEn = 1ULL << 1;      // HT Tunnel Translation Enable
inline constexpr u64 kCtrlEventLogEn = 1ULL << 2;   // Event Log Enable
inline constexpr u64 kCtrlEventIntEn = 1ULL << 3;   // Event Log Interrupt Enable
inline constexpr u64 kCtrlComWaitIntEn = 1ULL << 4; // Completion Wait Interrupt Enable
inline constexpr u64 kCtrlInvTimeOutShift = 5u;     // bits 7:5
inline constexpr u64 kCtrlInvTimeOutMask = 0x7ULL << kCtrlInvTimeOutShift;
inline constexpr u64 kCtrlPassPw = 1ULL << 8;    // Pass Posted Write
inline constexpr u64 kCtrlResPassPw = 1ULL << 9; // Response Pass Posted Write
inline constexpr u64 kCtrlCoherent = 1ULL << 10; // Coherent table/ring accesses
inline constexpr u64 kCtrlIsoc = 1ULL << 11;     // Isochronous traffic
inline constexpr u64 kCtrlCmdBufEn = 1ULL << 12; // Command Buffer Enable
inline constexpr u64 kCtrlPprLogEn = 1ULL << 13; // PPR Log Enable
inline constexpr u64 kCtrlPprIntEn = 1ULL << 14; // PPR Interrupt Enable
inline constexpr u64 kCtrlPprEn = 1ULL << 15;    // PPR Enable
inline constexpr u64 kCtrlGtEn = 1ULL << 16;     // Guest Translation Enable
inline constexpr u64 kCtrlGaEn = 1ULL << 17;     // Guest Virtual APIC Enable

// ---------------------------------------------------------------------------
// Exclusion Base Register (offset 0x0020) bits — AMD IOMMU Spec §3.5.5.
// ---------------------------------------------------------------------------

inline constexpr u64 kExclBaseEn = 1ULL << 0;
inline constexpr u64 kExclBaseAllow = 1ULL << 1;

// ---------------------------------------------------------------------------
// Extended Feature Register (EFR, offset 0x0030) bits — AMD IOMMU Spec §3.5.7.
// ---------------------------------------------------------------------------

inline constexpr u64 kEfrPreFSup = 1ULL << 0;
inline constexpr u64 kEfrPprSup = 1ULL << 1;
inline constexpr u64 kEfrXtSup = 1ULL << 2;
inline constexpr u64 kEfrNxSup = 1ULL << 3;
inline constexpr u64 kEfrGtSup = 1ULL << 4;
inline constexpr u64 kEfrIaSup = 1ULL << 6;
inline constexpr u64 kEfrGaSup = 1ULL << 7;
inline constexpr u64 kEfrHeSup = 1ULL << 8;
inline constexpr u64 kEfrPcSup = 1ULL << 9;
inline constexpr u64 kEfrHatsShift = 10u; // bits 11:10 (0=4-level, 1=5-level, 2=6-level)
inline constexpr u64 kEfrHatsMask = 0x3ULL << kEfrHatsShift;
inline constexpr u64 kEfrGatsShift = 12u; // bits 13:12
inline constexpr u64 kEfrGatsMask = 0x3ULL << kEfrGatsShift;
inline constexpr u64 kEfrGlxSupShift = 14u; // bits 15:14
inline constexpr u64 kEfrGlxSupMask = 0x3ULL << kEfrGlxSupShift;
inline constexpr u64 kEfrPasMaxShift = 32u; // bits 36:32
inline constexpr u64 kEfrPasMaxMask = 0x1FULL << kEfrPasMaxShift;

// ---------------------------------------------------------------------------
// Status Register (offset 0x2020) bits — AMD IOMMU Spec §3.5.12.
// ---------------------------------------------------------------------------

inline constexpr u64 kStatusEventOverflow = 1ULL << 0; // RW1C
inline constexpr u64 kStatusEventLogInt = 1ULL << 1;   // RW1C
inline constexpr u64 kStatusComWaitInt = 1ULL << 2;    // RW1C
inline constexpr u64 kStatusEventLogRun = 1ULL << 3;   // RO
inline constexpr u64 kStatusCmdBufRun = 1ULL << 4;     // RO
inline constexpr u64 kStatusPprOverflow = 1ULL << 5;   // RW1C
inline constexpr u64 kStatusPprInt = 1ULL << 6;        // RW1C
inline constexpr u64 kStatusPprLogRun = 1ULL << 7;     // RO
inline constexpr u64 kStatusGaLogRun = 1ULL << 8;      // RO
inline constexpr u64 kStatusGaLogOverflow = 1ULL << 9; // RW1C
inline constexpr u64 kStatusGaInt = 1ULL << 10;        // RW1C

inline constexpr u64 kStatusRw1cMask = kStatusEventOverflow | kStatusEventLogInt | kStatusComWaitInt |
                                       kStatusPprOverflow | kStatusPprInt | kStatusGaLogOverflow | kStatusGaInt;

// ---------------------------------------------------------------------------
// Base Register & Ring Pointer Encoders.
// ---------------------------------------------------------------------------

inline constexpr u32 kRingEntryBytes = 16u;
inline constexpr u8 kRingLenShift = 56u;
inline constexpr u8 kRingLen256 = 8u; // 2^8 = 256 entries = 4 KiB (minimum spec ring size)
inline constexpr u32 kRing4KBytes = 4096u;
inline constexpr u32 kRing4KEntries = kRing4KBytes / kRingEntryBytes; // 256
inline constexpr u64 kRingPtrMask = 0x000000000007FFF0ULL;            // bits 18:4 (16-byte aligned byte offset)

/// Encode DeviceTableBase register value from a 4 KiB-aligned physical base
/// and table byte length (`4 KiB .. 2 MiB`, multiple of 4 KiB).
[[nodiscard]] inline constexpr u64 EncodeDeviceTableBase(u64 phys_base, u32 size_bytes) noexcept
{
    const u32 clamped_pages =
        (size_bytes < kPageBytes)
            ? 1u
            : ((size_bytes > 512u * kPageBytes) ? 512u : (size_bytes / static_cast<u32>(kPageBytes)));
    const u64 size_field = static_cast<u64>(clamped_pages - 1u) & 0x1FFULL;
    return (phys_base & kPhysAddrMask) | size_field;
}

/// Encode CommandBufferBase / EventLogBase register value from a 4 KiB-aligned
/// physical base and log2(entry_count) (`8..15`; 8 = 256 entries = 4 KiB).
[[nodiscard]] inline constexpr u64 EncodeRingBase(u64 phys_base, u8 len_log2_entries) noexcept
{
    const u8 clamped = (len_log2_entries < 8u) ? 8u : ((len_log2_entries > 15u) ? 15u : len_log2_entries);
    return (phys_base & kPhysAddrMask) | (static_cast<u64>(clamped & 0xFu) << kRingLenShift);
}

/// Mask a byte offset into a ring buffer head/tail register value.
[[nodiscard]] inline constexpr u32 RingAdvanceOffset(u32 offset_bytes, u32 ring_bytes = kRing4KBytes) noexcept
{
    if (ring_bytes < kRingEntryBytes)
        return 0u;
    const u32 next = offset_bytes + kRingEntryBytes;
    return (next >= ring_bytes) ? 0u : next;
}

// ---------------------------------------------------------------------------
// 256-bit Device Table Entry (DTE) — AMD IOMMU Spec §2.2.2, Table 7.
// ---------------------------------------------------------------------------

inline constexpr u8 kDteModeDisabled = 0u; // Host PT translation disabled (passthrough if IR/IW set)
inline constexpr u8 kDteMode1Level = 1u;
inline constexpr u8 kDteMode2Level = 2u;
inline constexpr u8 kDteMode3Level = 3u; // 39-bit IOVA (512 GiB)
inline constexpr u8 kDteMode4Level = 4u; // 48-bit IOVA (256 TiB)
inline constexpr u8 kDteMode5Level = 5u; // 57-bit IOVA
inline constexpr u8 kDteMode6Level = 6u; // 64-bit IOVA

// DTE Qword 0 bits (bits 0..63).
inline constexpr u64 kDteQ0Valid = 1ULL << 0; // V
inline constexpr u64 kDteQ0Tv = 1ULL << 1;    // TV (Translation Information Valid)
inline constexpr u64 kDteQ0ModeShift = 9u;    // bits 11:9
inline constexpr u64 kDteQ0ModeMask = 0x7ULL << kDteQ0ModeShift;
inline constexpr u64 kDteQ0PtRootMask = kPhysAddrMask; // bits 51:12
inline constexpr u64 kDteQ0Ir = 1ULL << 61;            // I/O Read Permission
inline constexpr u64 kDteQ0Iw = 1ULL << 62;            // I/O Write Permission

// DTE Qword 1 bits (bits 64..127 -> local bits 0..63).
inline constexpr u64 kDteQ1DomainIdMask = 0xFFFFULL; // bits 15:0
inline constexpr u64 kDteQ1IotlbEnable = 1ULL << 32; // I (bit 96)
inline constexpr u64 kDteQ1SuppressFault = 1ULL << 33;
inline constexpr u64 kDteQ1AllowExcl = 1ULL << 39; // EX (bit 103)
inline constexpr u64 kDteQ1SysMgtShift = 40u;      // bits 41:40 (bits 105:104)
inline constexpr u64 kDteQ1SysMgtMask = 0x3ULL << kDteQ1SysMgtShift;

// DTE Qword 2 bits (bits 128..191 -> local bits 0..63).
inline constexpr u64 kDteQ2Iv = 1ULL << 0;          // IV (Interrupt Map Valid, bit 128)
inline constexpr u64 kDteQ2InitPass = 1ULL << 56;   // InitPass (bit 184)
inline constexpr u64 kDteQ2ExtIntPass = 1ULL << 57; // EIntPass (bit 185)
inline constexpr u64 kDteQ2NmiPass = 1ULL << 58;    // NMIPass (bit 186)
// Lint0Pass / Lint1Pass are DTE bits 190 / 191; bits 189:188 are IntCtl
// (Linux drivers/iommu/amd/amd_iommu_types.h: DEV_ENTRY_LINT0_PASS 0xbe,
// DEV_ENTRY_LINT1_PASS 0xbf, DTE_IRQ_REMAP_INTCTL (2ULL << 60) in data[2]).
inline constexpr u64 kDteQ2Lint0Pass = 1ULL << 62; // Lint0Pass (bit 190)
inline constexpr u64 kDteQ2Lint1Pass = 1ULL << 63; // Lint1Pass (bit 191)

struct alignas(32) AmdViDte
{
    u64 qword[4] = {0, 0, 0, 0};
};
static_assert(sizeof(AmdViDte) == 32, "AMD-Vi DTE must be exactly 256 bits (32 bytes)");

struct AmdViDteConfig
{
    bool valid = true;            // V
    bool tv = true;               // TV
    u8 mode = kDteMode4Level;     // 0..6 (3 = 3-level, 4 = 4-level)
    u64 page_table_root = 0;      // 4 KiB-aligned host PT root physical address
    u16 domain_id = 0;            // 16-bit DomainId
    bool ir = true;               // I/O Read
    bool iw = true;               // I/O Write
    u8 sys_mgt = 0;               // 2-bit SysMgt (0=abort, 1=fwd all, 2=fwd INTx, 3=translate)
    bool iv = false;              // Interrupt Map Valid
    bool init_pass = false;       // INIT Pass Through
    bool ext_int_pass = false;    // ExtInt Pass Through
    bool nmi_pass = false;        // NMI Pass Through
    bool lint0_pass = false;      // LINT0 Pass Through
    bool lint1_pass = false;      // LINT1 Pass Through
    bool allow_exclusion = false; // EX
    bool iotlb_enable = false;    // I
};

[[nodiscard]] inline constexpr AmdViDte EncodeDte(const AmdViDteConfig& cfg) noexcept
{
    AmdViDte dte{};
    u64 q0 = 0;
    if (cfg.valid)
        q0 |= kDteQ0Valid;
    if (cfg.tv)
        q0 |= kDteQ0Tv;
    q0 |= (static_cast<u64>(cfg.mode & 0x7u) << kDteQ0ModeShift);
    q0 |= (cfg.page_table_root & kDteQ0PtRootMask);
    if (cfg.ir)
        q0 |= kDteQ0Ir;
    if (cfg.iw)
        q0 |= kDteQ0Iw;

    u64 q1 = static_cast<u64>(cfg.domain_id);
    if (cfg.iotlb_enable)
        q1 |= kDteQ1IotlbEnable;
    if (cfg.allow_exclusion)
        q1 |= kDteQ1AllowExcl;
    q1 |= (static_cast<u64>(cfg.sys_mgt & 0x3u) << kDteQ1SysMgtShift);

    u64 q2 = 0;
    if (cfg.iv)
        q2 |= kDteQ2Iv;
    if (cfg.init_pass)
        q2 |= kDteQ2InitPass;
    if (cfg.ext_int_pass)
        q2 |= kDteQ2ExtIntPass;
    if (cfg.nmi_pass)
        q2 |= kDteQ2NmiPass;
    if (cfg.lint0_pass)
        q2 |= kDteQ2Lint0Pass;
    if (cfg.lint1_pass)
        q2 |= kDteQ2Lint1Pass;

    dte.qword[0] = q0;
    dte.qword[1] = q1;
    dte.qword[2] = q2;
    dte.qword[3] = 0;
    return dte;
}

[[nodiscard]] inline constexpr AmdViDteConfig DecodeDte(const AmdViDte& dte) noexcept
{
    AmdViDteConfig cfg{};
    const u64 q0 = dte.qword[0];
    const u64 q1 = dte.qword[1];
    const u64 q2 = dte.qword[2];

    cfg.valid = (q0 & kDteQ0Valid) != 0;
    cfg.tv = (q0 & kDteQ0Tv) != 0;
    cfg.mode = static_cast<u8>((q0 & kDteQ0ModeMask) >> kDteQ0ModeShift);
    cfg.page_table_root = q0 & kDteQ0PtRootMask;
    cfg.ir = (q0 & kDteQ0Ir) != 0;
    cfg.iw = (q0 & kDteQ0Iw) != 0;

    cfg.domain_id = static_cast<u16>(q1 & kDteQ1DomainIdMask);
    cfg.iotlb_enable = (q1 & kDteQ1IotlbEnable) != 0;
    cfg.allow_exclusion = (q1 & kDteQ1AllowExcl) != 0;
    cfg.sys_mgt = static_cast<u8>((q1 & kDteQ1SysMgtMask) >> kDteQ1SysMgtShift);

    cfg.iv = (q2 & kDteQ2Iv) != 0;
    cfg.init_pass = (q2 & kDteQ2InitPass) != 0;
    cfg.ext_int_pass = (q2 & kDteQ2ExtIntPass) != 0;
    cfg.nmi_pass = (q2 & kDteQ2NmiPass) != 0;
    cfg.lint0_pass = (q2 & kDteQ2Lint0Pass) != 0;
    cfg.lint1_pass = (q2 & kDteQ2Lint1Pass) != 0;
    return cfg;
}

/// Convenience helper: set both Lint0Pass and Lint1Pass flags on a config.
inline constexpr void SetLintPass(AmdViDteConfig& cfg, bool enable) noexcept
{
    cfg.lint0_pass = enable;
    cfg.lint1_pass = enable;
}

// ---------------------------------------------------------------------------
// Command Buffer 128-bit Descriptors — AMD IOMMU Spec §2.4, Table 12.
// ---------------------------------------------------------------------------

enum class AmdViCmdOpcode : u8
{
    CompletionWait = 0x01u,
    InvalidateDevtabEntry = 0x02u,
    InvalidateIommuPages = 0x03u,
    InvalidateIotlbPages = 0x04u,
    InvalidateIntTable = 0x05u,
    PrefetchIommuPages = 0x06u,
    CompletePprRequest = 0x07u,
    InvalidateIommuAll = 0x08u,
};

inline constexpr u64 kCmdOpcodeShift = 60u; // bits 63:60 of qword[0] (bits 31:28 of dw[1])
inline constexpr u64 kCmdOpcodeMask = 0xFULL << kCmdOpcodeShift;

// COMPLETION_WAIT flags in qword[0] bits 2:0.
inline constexpr u64 kCmdCwStore = 1ULL << 0;                     // s: write StoreData to StoreAddress
inline constexpr u64 kCmdCwInterrupt = 1ULL << 1;                 // i: set Status.ComWaitInt
inline constexpr u64 kCmdCwFlushQueue = 1ULL << 2;                // f: flush prior commands
inline constexpr u64 kCmdCwStoreAddrMask = 0x000FFFFFFFFFFFF8ULL; // bits 51:3

// INVALIDATE_IOMMU_PAGES flags in qword[1] bits 1:0 and full-range sentinel.
inline constexpr u64 kCmdInvPagesSize = 1ULL << 0; // S: size > 4 KiB encoded via trailing 1s
inline constexpr u64 kCmdInvPagesPde = 1ULL << 1;  // PDE: flush page-directory cache too
inline constexpr u64 kCmdInvPagesAllAddr = 0x7FFFFFFFFFFFF000ULL;

struct alignas(16) AmdViCommand
{
    u64 qword[2] = {0, 0};
};
static_assert(sizeof(AmdViCommand) == 16, "AMD-Vi command descriptor must be 128 bits (16 bytes)");

[[nodiscard]] inline constexpr u8 CommandOpcode(const AmdViCommand& cmd) noexcept
{
    return static_cast<u8>((cmd.qword[0] & kCmdOpcodeMask) >> kCmdOpcodeShift);
}

/// Build a COMPLETION_WAIT (0x01) descriptor.
[[nodiscard]] inline constexpr AmdViCommand MakeCmdCompletionWait(u64 store_addr, u64 store_data, bool store,
                                                                  bool interrupt, bool flush_queue) noexcept
{
    AmdViCommand cmd{};
    u64 q0 = (static_cast<u64>(AmdViCmdOpcode::CompletionWait) << kCmdOpcodeShift);
    if (store)
    {
        q0 |= kCmdCwStore | (store_addr & kCmdCwStoreAddrMask);
    }
    if (interrupt)
        q0 |= kCmdCwInterrupt;
    if (flush_queue)
        q0 |= kCmdCwFlushQueue;
    cmd.qword[0] = q0;
    cmd.qword[1] = store ? store_data : 0ULL;
    return cmd;
}

/// Build an INVALIDATE_DEVTAB_ENTRY (0x02) descriptor for a single PCI DeviceID.
[[nodiscard]] inline constexpr AmdViCommand MakeCmdInvalidateDevtabEntry(u16 device_id) noexcept
{
    AmdViCommand cmd{};
    cmd.qword[0] =
        (static_cast<u64>(AmdViCmdOpcode::InvalidateDevtabEntry) << kCmdOpcodeShift) | static_cast<u64>(device_id);
    cmd.qword[1] = 0ULL;
    return cmd;
}

/// Build an INVALIDATE_IOMMU_PAGES (0x03) descriptor for a domain/address range.
[[nodiscard]] inline constexpr AmdViCommand MakeCmdInvalidateIommuPages(u16 domain_id, u64 address, bool size_bit,
                                                                        bool pde_bit) noexcept
{
    AmdViCommand cmd{};
    cmd.qword[0] = (static_cast<u64>(AmdViCmdOpcode::InvalidateIommuPages) << kCmdOpcodeShift) |
                   (static_cast<u64>(domain_id) << 32);
    cmd.qword[1] = (address & ~0xFFFULL) | (pde_bit ? kCmdInvPagesPde : 0ULL) | (size_bit ? kCmdInvPagesSize : 0ULL);
    return cmd;
}

/// Build an INVALIDATE_IOMMU_ALL (0x08) descriptor (invalidates all cached
/// DTEs, I/O page-table translations, and interrupt remapping entries).
[[nodiscard]] inline constexpr AmdViCommand MakeCmdInvalidateIommuAll() noexcept
{
    AmdViCommand cmd{};
    cmd.qword[0] = static_cast<u64>(AmdViCmdOpcode::InvalidateIommuAll) << kCmdOpcodeShift;
    cmd.qword[1] = 0ULL;
    return cmd;
}

/// Build a global device-table invalidation descriptor. Per AMD IOMMU Spec
/// §2.4.8, global device-table invalidation is performed via INVALIDATE_IOMMU_ALL
/// (opcode 0x08) when EFR.IASup=1. On legacy silicon without EFR.IASup, callers
/// must issue wait-batched INVALIDATE_DEVTAB_ENTRY for every DeviceID in the
/// active Device Table plus INVALIDATE_IOMMU_PAGES(ALL) across all 65,536
/// 16-bit DomainIDs (gm:s13:02).
[[nodiscard]] inline constexpr AmdViCommand MakeCmdInvalidateDevtabAll() noexcept
{
    return MakeCmdInvalidateIommuAll();
}

/// 4 KiB-aligned Command Buffer ring storage (256 x 16-byte descriptors).
struct alignas(4096) AmdViCommandRing4K
{
    AmdViCommand entries[kRing4KEntries];
};
static_assert(sizeof(AmdViCommandRing4K) == kRing4KBytes, "AMD-Vi 4 KiB command ring must be 4096 bytes");
static_assert(alignof(AmdViCommandRing4K) == kRing4KBytes, "AMD-Vi command ring must be 4 KiB aligned");

// ---------------------------------------------------------------------------
// Event Log 128-bit Event Records & Decoder — AMD IOMMU Spec §2.5.3.
// ---------------------------------------------------------------------------

enum class AmdViEventCode : u8
{
    Unknown = 0x00u,
    IllegalDevTableEntry = 0x01u,
    IoPageFault = 0x02u,
    DevTabHardwareError = 0x03u,
    PageTabHardwareError = 0x04u,
    IllegalCommandError = 0x05u,
    CommandHardwareError = 0x06u,
    IotlbInvTimeout = 0x07u,
    InvalidDeviceRequest = 0x08u,
    InvalidPprRequest = 0x09u,
    EventCounterZero = 0x0Fu,
};

inline constexpr u64 kEventCodeShift = 60u; // bits 63:60 of qword[0] (bits 31:28 of dw[1])
inline constexpr u64 kEventCodeMask = 0xFULL << kEventCodeShift;

// IO_PAGE_FAULT flag bits inside dw[1] bits 27:16 (qword[0] bits 59:48).
inline constexpr u16 kEventFlagGn = 1u << 0; // Guest/Nested
inline constexpr u16 kEventFlagNx = 1u << 1; // No-Execute
inline constexpr u16 kEventFlagUs = 1u << 2; // User/Supervisor
inline constexpr u16 kEventFlagI = 1u << 3;  // Interrupt request
inline constexpr u16 kEventFlagPr = 1u << 4; // Present
inline constexpr u16 kEventFlagRw = 1u << 5; // 1 = Write, 0 = Read
inline constexpr u16 kEventFlagPe = 1u << 6; // Permission error
inline constexpr u16 kEventFlagRz = 1u << 7; // Reserved bit non-zero
inline constexpr u16 kEventFlagTr = 1u << 8; // Translation vs Transaction

struct alignas(16) AmdViRawEvent
{
    u64 qword[2] = {0, 0};
};
static_assert(sizeof(AmdViRawEvent) == 16, "AMD-Vi event record must be 128 bits (16 bytes)");

struct AmdViEvent
{
    AmdViEventCode code = AmdViEventCode::Unknown;
    u8 raw_code = 0;
    u16 device_id = 0;
    u16 domain_id = 0;
    u16 flags = 0; // 12-bit event flags (qword[0] bits 59:48)
    u64 address = 0;
    bool valid = false;
};

[[nodiscard]] inline constexpr AmdViEvent DecodeEvent(u64 q0, u64 q1) noexcept
{
    AmdViEvent ev{};
    const u8 raw_code = static_cast<u8>((q0 & kEventCodeMask) >> kEventCodeShift);
    ev.raw_code = raw_code;
    ev.device_id = static_cast<u16>(q0 & 0xFFFFULL);
    ev.domain_id = static_cast<u16>((q0 >> 32) & 0xFFFFULL);
    ev.flags = static_cast<u16>((q0 >> 48) & 0x0FFFULL);
    ev.address = q1;

    switch (raw_code)
    {
    case 0x01u:
        ev.code = AmdViEventCode::IllegalDevTableEntry;
        ev.valid = true;
        break;
    case 0x02u:
        ev.code = AmdViEventCode::IoPageFault;
        ev.valid = true;
        break;
    case 0x03u:
        ev.code = AmdViEventCode::DevTabHardwareError;
        ev.valid = true;
        break;
    case 0x04u:
        ev.code = AmdViEventCode::PageTabHardwareError;
        ev.valid = true;
        break;
    case 0x05u:
        ev.code = AmdViEventCode::IllegalCommandError;
        ev.valid = true;
        break;
    case 0x06u:
        ev.code = AmdViEventCode::CommandHardwareError;
        ev.valid = true;
        break;
    case 0x07u:
        ev.code = AmdViEventCode::IotlbInvTimeout;
        ev.valid = true;
        break;
    case 0x08u:
        ev.code = AmdViEventCode::InvalidDeviceRequest;
        ev.valid = true;
        break;
    case 0x09u:
        ev.code = AmdViEventCode::InvalidPprRequest;
        ev.valid = true;
        break;
    case 0x0Fu:
        ev.code = AmdViEventCode::EventCounterZero;
        ev.valid = true;
        break;
    default:
        ev.code = AmdViEventCode::Unknown;
        ev.valid = false;
        break;
    }
    return ev;
}

[[nodiscard]] inline constexpr AmdViEvent DecodeEvent(const AmdViRawEvent& raw) noexcept
{
    return DecodeEvent(raw.qword[0], raw.qword[1]);
}

[[nodiscard]] inline constexpr const char* EventCodeName(AmdViEventCode code) noexcept
{
    switch (code)
    {
    case AmdViEventCode::IllegalDevTableEntry:
        return "ILLEGAL_DEV_TABLE_ENTRY";
    case AmdViEventCode::IoPageFault:
        return "IO_PAGE_FAULT";
    case AmdViEventCode::DevTabHardwareError:
        return "DEV_TAB_HARDWARE_ERROR";
    case AmdViEventCode::PageTabHardwareError:
        return "PAGE_TAB_HARDWARE_ERROR";
    case AmdViEventCode::IllegalCommandError:
        return "ILLEGAL_COMMAND_ERROR";
    case AmdViEventCode::CommandHardwareError:
        return "COMMAND_HARDWARE_ERROR";
    case AmdViEventCode::IotlbInvTimeout:
        return "IOTLB_INV_TIMEOUT";
    case AmdViEventCode::InvalidDeviceRequest:
        return "INVALID_DEVICE_REQUEST";
    case AmdViEventCode::InvalidPprRequest:
        return "INVALID_PPR_REQUEST";
    case AmdViEventCode::EventCounterZero:
        return "EVENT_COUNTER_ZERO";
    case AmdViEventCode::Unknown:
    default:
        return "UNKNOWN";
    }
}

/// 4 KiB-aligned Event Log ring storage (256 x 16-byte event entries).
struct alignas(4096) AmdViEventRing4K
{
    AmdViRawEvent entries[kRing4KEntries];
};
static_assert(sizeof(AmdViEventRing4K) == kRing4KBytes, "AMD-Vi 4 KiB event ring must be 4096 bytes");
static_assert(alignof(AmdViEventRing4K) == kRing4KBytes, "AMD-Vi event ring must be 4 KiB aligned");

// ---------------------------------------------------------------------------
// AMD I/O Page-Table Entry (PDE/PTE) Helpers — AMD IOMMU Spec §2.2.3 & §2.2.6.
// ---------------------------------------------------------------------------

inline constexpr u64 kPtePresent = 1ULL << 0; // PR
inline constexpr u64 kPteNextLevelShift = 9u; // bits 11:9
inline constexpr u64 kPteNextLevelMask = 0x7ULL << kPteNextLevelShift;
inline constexpr u64 kPteFc = 1ULL << 60; // FC (Force Coherent)
inline constexpr u64 kPteIr = 1ULL << 61; // IR (I/O Read Permission)
inline constexpr u64 kPteIw = 1ULL << 62; // IW (I/O Write Permission)

inline constexpr u8 kPteNextLevelLeaf4K = 0u; // 4 KiB leaf at level 1
inline constexpr u8 kPteNextLevelPt = 1u;     // points to level-1 PT
inline constexpr u8 kPteNextLevelPd = 2u;     // points to level-2 PD
inline constexpr u8 kPteNextLevelPdpt = 3u;   // points to level-3 PDPT
inline constexpr u8 kPteNextLevelLarge = 7u;  // large page leaf (>4 KiB; size encoded in address low bits)

// AMD IOMMU Spec Table 11 large-page size bit encodings (NextLevel = 7):
//   For page_size = 2^k (k >= 13): bit (k-1) = 0, bits [k-2 : 12] = 1.
//   2 MiB (k=21): bit 20 = 0, bits 19:12 = 1 -> 0x000FF000ULL
//   1 GiB (k=30): bit 29 = 0, bits 28:12 = 1 -> 0x1FFFF000ULL
inline constexpr u64 kPteLarge2MSizeEncoding = 0x00000000000FF000ULL;
inline constexpr u64 kPteLarge1GSizeEncoding = 0x000000001FFFF000ULL;
inline constexpr u64 kPteLarge2MAddrMask = 0x000FFFFFFFE00000ULL; // bits 51:21
inline constexpr u64 kPteLarge1GAddrMask = 0x000FFFFFC0000000ULL; // bits 51:30

/// Encode a non-leaf I/O page-directory entry (PML4E -> next_level=3,
/// PDPTE -> next_level=2, PDE -> next_level=1).
[[nodiscard]] inline constexpr u64 MakeIoDirEntry(u64 next_table_phys, u8 next_level, bool ir = true, bool iw = true,
                                                  bool fc = false) noexcept
{
    u64 e =
        kPtePresent | (static_cast<u64>(next_level & 0x7u) << kPteNextLevelShift) | (next_table_phys & kPhysAddrMask);
    if (fc)
        e |= kPteFc;
    if (ir)
        e |= kPteIr;
    if (iw)
        e |= kPteIw;
    return e;
}

/// Encode a 4 KiB leaf PTE (level 1, NextLevel = 0).
[[nodiscard]] inline constexpr u64 MakeIoLeafPte4K(u64 phys_addr, bool ir = true, bool iw = true,
                                                   bool fc = false) noexcept
{
    return MakeIoDirEntry(phys_addr, kPteNextLevelLeaf4K, ir, iw, fc);
}

/// Encode a 2 MiB large-page leaf PDE (level 2, NextLevel = 7).
[[nodiscard]] inline constexpr u64 MakeIoLeafPde2M(u64 phys_addr_2m, bool ir = true, bool iw = true,
                                                   bool fc = false) noexcept
{
    u64 e = kPtePresent | (static_cast<u64>(kPteNextLevelLarge) << kPteNextLevelShift) |
            (phys_addr_2m & kPteLarge2MAddrMask) | kPteLarge2MSizeEncoding;
    if (fc)
        e |= kPteFc;
    if (ir)
        e |= kPteIr;
    if (iw)
        e |= kPteIw;
    return e;
}

/// Encode a 1 GiB large-page leaf PDPTE (level 3, NextLevel = 7).
[[nodiscard]] inline constexpr u64 MakeIoLeafPdpte1G(u64 phys_addr_1g, bool ir = true, bool iw = true,
                                                     bool fc = false) noexcept
{
    u64 e = kPtePresent | (static_cast<u64>(kPteNextLevelLarge) << kPteNextLevelShift) |
            (phys_addr_1g & kPteLarge1GAddrMask) | kPteLarge1GSizeEncoding;
    if (fc)
        e |= kPteFc;
    if (ir)
        e |= kPteIr;
    if (iw)
        e |= kPteIw;
    return e;
}

[[nodiscard]] inline constexpr u8 PteNextLevel(u64 entry) noexcept
{
    return static_cast<u8>((entry & kPteNextLevelMask) >> kPteNextLevelShift);
}

[[nodiscard]] inline constexpr bool PteIsPresent(u64 entry) noexcept
{
    return (entry & kPtePresent) != 0;
}

[[nodiscard]] inline constexpr bool PteIsLargeLeaf(u64 entry) noexcept
{
    return PteIsPresent(entry) && PteNextLevel(entry) == kPteNextLevelLarge;
}

/// Decode the mapped page size in bytes for a present leaf PTE/PDE/PDPTE.
/// Returns 4096 for NextLevel=0; decodes the trailing-1 bit pattern for
/// NextLevel=7 (e.g. 2 MiB or 1 GiB); returns 0 for non-present or directory entries.
[[nodiscard]] inline constexpr u64 PteLeafPageSizeBytes(u64 entry) noexcept
{
    if (!PteIsPresent(entry))
        return 0ULL;
    const u8 nl = PteNextLevel(entry);
    if (nl == kPteNextLevelLeaf4K)
        return kPageBytes;
    if (nl != kPteNextLevelLarge)
        return 0ULL;

    // Scan bits 12..50 for the first 0 bit: bit k==0 means page_size = 2^(k+1).
    for (u32 bit = 12u; bit < 51u; ++bit)
    {
        if (((entry >> bit) & 1ULL) == 0ULL)
        {
            return 1ULL << (bit + 1u);
        }
    }
    return 0ULL;
}

/// Extract the physical base address from a present leaf PTE/PDE/PDPTE.
[[nodiscard]] inline constexpr u64 PteLeafPhysBase(u64 entry) noexcept
{
    const u64 page_size = PteLeafPageSizeBytes(entry);
    if (page_size == 0ULL)
        return 0ULL;
    return (entry & kPhysAddrMask) & ~(page_size - 1ULL);
}

// ---------------------------------------------------------------------------
// IVMD Identity Region Range Builder — AMD IOMMU Spec §5.2.3, Table 97.
// ---------------------------------------------------------------------------

// IVMD flags byte (AMD IOMMU Spec Table 97).
inline constexpr u8 kIvmdFlagUnity = 1u << 0;     // Unity (identity) mapping required
inline constexpr u8 kIvmdFlagIr = 1u << 1;        // I/O Read permitted
inline constexpr u8 kIvmdFlagIw = 1u << 2;        // I/O Write permitted
inline constexpr u8 kIvmdFlagExclusion = 1u << 3; // Exclusion range

struct AmdViIvmdRange
{
    u64 phys_start = 0; // 4 KiB-aligned inclusive start
    u64 phys_end = 0;   // 4 KiB-aligned exclusive end
    u16 devid_start = 0;
    u16 devid_end = 0;
    u8 block_type = 0;
    bool unity = false;
    bool ir = false;
    bool iw = false;
    bool exclusion = false;
    bool valid = false;
};

/// Build a page-aligned, overflow-checked IVMD identity region range from raw
/// IVRS IVMD fields. Returns `valid = false` if `memory_length == 0` or the
/// address range overflows 64 bits or exceeds the 52-bit physical address space.
[[nodiscard]] inline constexpr AmdViIvmdRange BuildIvmdIdentityRange(u8 block_type, u8 flags, u16 devid_start,
                                                                     u16 aux_data, u64 start_address,
                                                                     u64 memory_length) noexcept
{
    AmdViIvmdRange r{};
    if (memory_length == 0ULL)
        return r;
    if (start_address > (~0ULL - memory_length))
        return r;

    const u64 raw_end = start_address + memory_length;
    const u64 aligned_start = start_address & ~(kPageBytes - 1ULL);
    if (raw_end > (~0ULL - (kPageBytes - 1ULL)))
        return r;
    const u64 aligned_end = (raw_end + (kPageBytes - 1ULL)) & ~(kPageBytes - 1ULL);

    constexpr u64 kMaxPhys52 = 1ULL << 52;
    if (aligned_start >= kMaxPhys52 || aligned_end > kMaxPhys52 || aligned_end <= aligned_start)
        return r;

    r.phys_start = aligned_start;
    r.phys_end = aligned_end;
    r.block_type = block_type;
    r.devid_start = devid_start;
    // Per AMD IOMMU Spec §5.2.3:
    //   0x20 (all devices): 0x0000..0xFFFF
    //   0x21 (single device): devid_start..devid_start
    //   0x22 (range): devid_start..aux_data
    if (block_type == 0x20u)
    {
        r.devid_start = 0x0000u;
        r.devid_end = 0xFFFFu;
    }
    else if (block_type == 0x21u)
    {
        r.devid_end = devid_start;
    }
    else if (block_type == 0x22u)
    {
        if (aux_data < devid_start)
            return AmdViIvmdRange{};
        r.devid_end = aux_data;
    }
    else
    {
        return AmdViIvmdRange{};
    }

    r.unity = (flags & kIvmdFlagUnity) != 0u;
    r.ir = (flags & kIvmdFlagIr) != 0u;
    r.iw = (flags & kIvmdFlagIw) != 0u;
    r.exclusion = (flags & kIvmdFlagExclusion) != 0u;
    r.valid = true;
    return r;
}

/// One IVHD block, reduced to what identifies the IOMMU it describes.
struct AmdViIvhdUnitKey
{
    u64 base; // IOMMU register-file base (IVHD IOMMU Base Address)
    u8 type;  // IVHD block type: 10h, 11h or 40h
};

/// Firmware describes one IOMMU with an IVHD of each type it supports (10h,
/// 11h, 40h; QEMU's amd-iommu emits 10h and 11h for its one unit). Each block
/// carries the same register-file base, so registering every block as a unit
/// programs one register file twice: the second CmdBase/EventBase write wins,
/// and the first unit's command tail and event head then index buffers the
/// hardware no longer uses. Linux likewise initialises only the highest
/// supported IVHD type (amd_iommu_init.c get_highest_supported_ivhd_type).
///
/// Writes into `selected` the index (into `keys`) of the highest-type block
/// for each distinct register base, in order of first appearance; returns the
/// count (at most `max_selected`; further distinct bases are dropped). Pure.
inline u32 AmdViSelectIvhdUnits(const AmdViIvhdUnitKey* keys, u32 count, u32* selected, u32 max_selected)
{
    u32 n = 0u;
    if (keys == nullptr || selected == nullptr)
    {
        return 0u;
    }
    for (u32 i = 0u; i < count; ++i)
    {
        bool same_unit = false;
        for (u32 j = 0u; j < n; ++j)
        {
            if (keys[selected[j]].base == keys[i].base)
            {
                if (keys[i].type > keys[selected[j]].type)
                {
                    selected[j] = i;
                }
                same_unit = true;
                break;
            }
        }
        if (!same_unit && n < max_selected)
        {
            selected[n++] = i;
        }
    }
    return n;
}

} // namespace duetos::drivers::iommu::amdvi
