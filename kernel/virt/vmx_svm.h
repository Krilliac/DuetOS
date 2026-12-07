#pragma once

#include "util/types.h"

/*
 * DuetOS — Intel VT-x (VMX) VMCS & AMD-V (SVM) VMCB Hypervisor Core.
 *
 * Pure freestanding C++23 (ZERO inline asm, ZERO std::, ZERO heap allocation)
 * so this module compiles cleanly in both the bare-metal x86_64 kernel and
 * hosted Clang/MSVC unit tests.
 *
 * References:
 *   - Intel 64 and IA-32 Architectures SDM Vol. 3C & 3D:
 *       §24.6   VM-Execution Control Fields & VMCS Field Encodings (App. B)
 *       §26.2–3 VM-Entry Control & Guest-State Consistency Checks
 *       §27.2   VM-Exit Reason & Exit Qualification Formats (App. C)
 *       §31.5   IA32_VMX_TRUE_*_CTLS Allowed-0 / Allowed-1 Bit Contracts
 *   - AMD64 Architecture Programmer's Manual Vol. 2:
 *       §15.5.1 VMCB Canonicalization & Consistency Checks
 *       §15.10  IOIO & MSR Intercepts
 *       §15.25  Nested Paging & #VMEXIT(NPF) Error Codes
 *       App. B  VMCB Control Area & State Save Area Offsets
 *       App. C  SVM Intercept Exit Codes
 */

namespace duetos::virt
{

// ---------------------------------------------------------------------------
// Architectural MSR indices (Intel VT-x & AMD-V)
// ---------------------------------------------------------------------------

inline constexpr u32 kMsrIa32Efer = 0xC0000080u;
inline constexpr u32 kMsrIa32VmxBasic = 0x00000480u;
inline constexpr u32 kMsrIa32VmxPinbasedCtls = 0x00000481u;
inline constexpr u32 kMsrIa32VmxProcbasedCtls = 0x00000482u;
inline constexpr u32 kMsrIa32VmxExitCtls = 0x00000483u;
inline constexpr u32 kMsrIa32VmxEntryCtls = 0x00000484u;
inline constexpr u32 kMsrIa32VmxCr0Fixed0 = 0x00000486u;
inline constexpr u32 kMsrIa32VmxCr0Fixed1 = 0x00000487u;
inline constexpr u32 kMsrIa32VmxCr4Fixed0 = 0x00000488u;
inline constexpr u32 kMsrIa32VmxCr4Fixed1 = 0x00000489u;
inline constexpr u32 kMsrIa32VmxProcbasedCtls2 = 0x0000048Bu;
inline constexpr u32 kMsrIa32VmxEptVpidCap = 0x0000048Cu;
inline constexpr u32 kMsrIa32VmxTruePinbasedCtls = 0x0000048Du;
inline constexpr u32 kMsrIa32VmxTrueProcbasedCtls = 0x0000048Eu;
inline constexpr u32 kMsrIa32VmxTrueExitCtls = 0x0000048Fu;
inline constexpr u32 kMsrIa32VmxTrueEntryCtls = 0x00000490u;

inline constexpr u32 kMsrAmdVmCr = 0xC0010114u;
inline constexpr u32 kMsrAmdVmHsavePa = 0xC0010117u;

// ---------------------------------------------------------------------------
// CR0 / CR4 / EFER / RFLAGS bit constants
// ---------------------------------------------------------------------------

inline constexpr u64 kCr0Pe = 1ULL << 0;
inline constexpr u64 kCr0Mp = 1ULL << 1;
inline constexpr u64 kCr0Em = 1ULL << 2;
inline constexpr u64 kCr0Ts = 1ULL << 3;
inline constexpr u64 kCr0Et = 1ULL << 4;
inline constexpr u64 kCr0Ne = 1ULL << 5;
inline constexpr u64 kCr0Wp = 1ULL << 16;
inline constexpr u64 kCr0Am = 1ULL << 18;
inline constexpr u64 kCr0Nw = 1ULL << 29;
inline constexpr u64 kCr0Cd = 1ULL << 30;
inline constexpr u64 kCr0Pg = 1ULL << 31;

inline constexpr u64 kCr4Pae = 1ULL << 5;
inline constexpr u64 kCr4Pge = 1ULL << 7;
inline constexpr u64 kCr4Osfxsr = 1ULL << 9;
inline constexpr u64 kCr4Vmxe = 1ULL << 13;

inline constexpr u64 kEferSce = 1ULL << 0;
inline constexpr u64 kEferLme = 1ULL << 8;
inline constexpr u64 kEferLma = 1ULL << 10;
inline constexpr u64 kEferNxe = 1ULL << 11;
inline constexpr u64 kEferSvme = 1ULL << 12;

inline constexpr u64 kRflagsFixed1 = 1ULL << 1;
inline constexpr u64 kRflagsReservedZeroMask = 0xFFFFFFFFFFC08028ULL;

inline constexpr u32 kSegArLongModeBit = 1u << 13;
inline constexpr u32 kSegArDefaultOpBit = 1u << 14;

// ---------------------------------------------------------------------------
// Intel VT-x VM-Execution, VM-Exit, and VM-Entry Control Bits
// ---------------------------------------------------------------------------

inline constexpr u32 kVmxPinExtIntrExiting = 1u << 0;
inline constexpr u32 kVmxPinNmiExiting = 1u << 3;
inline constexpr u32 kVmxPinVirtualNmis = 1u << 5;
inline constexpr u32 kVmxPinPreemptionTimer = 1u << 6;

inline constexpr u32 kVmxProcHltExiting = 1u << 7;
inline constexpr u32 kVmxProcInvlpgExiting = 1u << 9;
inline constexpr u32 kVmxProcCr3LoadExiting = 1u << 15;
inline constexpr u32 kVmxProcCr3StoreExiting = 1u << 16;
inline constexpr u32 kVmxProcUncondIoExiting = 1u << 24;
inline constexpr u32 kVmxProcUseIoBitmaps = 1u << 25;
inline constexpr u32 kVmxProcUseMsrBitmaps = 1u << 28;
inline constexpr u32 kVmxProcActivateSecondary = 1u << 31;

inline constexpr u32 kVmxSecProcEnableEpt = 1u << 1;
inline constexpr u32 kVmxSecProcEnableRdtscp = 1u << 3;
inline constexpr u32 kVmxSecProcEnableVpid = 1u << 5;
inline constexpr u32 kVmxSecProcUnrestrictedGuest = 1u << 7;
inline constexpr u32 kVmxSecProcEnableInvpcid = 1u << 12;

inline constexpr u32 kVmxExitHostAddrSpaceSize = 1u << 9;
inline constexpr u32 kVmxExitAckIntrOnExit = 1u << 15;
inline constexpr u32 kVmxExitSaveIa32Efer = 1u << 20;
inline constexpr u32 kVmxExitLoadIa32Efer = 1u << 21;

inline constexpr u32 kVmxEntryIa32eGuest = 1u << 9;
inline constexpr u32 kVmxEntryLoadIa32Efer = 1u << 15;

// ---------------------------------------------------------------------------
// 1. VMX Control MSR Adjustment (Intel SDM Vol. 3D Appendix A.3–A.5)
// ---------------------------------------------------------------------------

/// Enforce `IA32_VMX_TRUE_*_CTLS` (or legacy `IA32_VMX_*_CTLS` / `PROCBASED_CTLS2`)
/// allowed-0 (low 32 bits: 1 = must-be-1) and allowed-1 (high 32 bits: 1 = allowed-to-be-1)
/// contracts.
///
/// - `requested_1`: bits the hypervisor requires to be 1.
/// - `requested_0`: bits the hypervisor requires to be 0.
/// - `cap_msr`: 64-bit capability MSR value.
/// - `out_ctls`: receives the adjusted 32-bit control word on success.
///
/// Returns false if `out_ctls == nullptr`, `cap_msr` itself is inconsistent
/// (`allowed0 & ~allowed1 != 0`), `requested_1` and `requested_0` overlap, or any
/// requested 1/0 bit conflicts with the MSR's mandatory fixed bits.
bool AdjustVmxControls(u32 requested_1, u32 requested_0, u64 cap_msr, u32* out_ctls);

// ---------------------------------------------------------------------------
// 2. VMCS Field Encoding Constants (Intel SDM Vol. 3D Appendix B)
// ---------------------------------------------------------------------------

enum class VmcsField : u32
{
    // 16-bit Control Fields
    Vpid = 0x0000u,

    // 16-bit Guest-State Fields
    GuestEsSelector = 0x0800u,
    GuestCsSelector = 0x0802u,
    GuestSsSelector = 0x0804u,
    GuestDsSelector = 0x0806u,
    GuestFsSelector = 0x0808u,
    GuestGsSelector = 0x080Au,
    GuestLdtrSelector = 0x080Cu,
    GuestTrSelector = 0x080Eu,

    // 64-bit Control Fields
    IoBitmapA = 0x2000u,
    IoBitmapB = 0x2002u,
    MsrBitmap = 0x2004u,
    EptPointer = 0x201Au,

    // 64-bit Read-Only Data Fields
    GuestPhysAddr = 0x2400u,

    // 64-bit Guest-State Fields
    VmcsLinkPointer = 0x2800u,
    GuestIa32Efer = 0x2806u,

    // 32-bit Control Fields
    PinBasedCtls = 0x4000u,
    CpuBasedCtls = 0x4002u,
    ExceptionBitmap = 0x4004u,
    VmExitCtls = 0x400Cu,
    VmEntryCtls = 0x4012u,
    SecondaryCpuBasedCtls = 0x401Eu,

    // 32-bit Read-Only Data Fields
    VmInstructionError = 0x4400u,
    ExitReason = 0x4402u,
    VmExitIntrInfo = 0x4404u,
    VmExitInstructionLen = 0x440Cu,

    // Natural-Width Read-Only Data Fields
    ExitQualification = 0x6400u,
    GuestLinearAddr = 0x640Au,

    // Natural-Width Guest-State Fields
    GuestCr0 = 0x6800u,
    GuestCr3 = 0x6802u,
    GuestCr4 = 0x6804u,
    GuestGdtrBase = 0x6816u,
    GuestIdtrBase = 0x6818u,
    GuestDr7 = 0x681Au,
    GuestRsp = 0x681Cu,
    GuestRip = 0x681Eu,
    GuestRflags = 0x6820u,
};

inline constexpr u32 VmcsFieldCode(VmcsField field)
{
    return static_cast<u32>(field);
}

// ---------------------------------------------------------------------------
// 3. VMCS Shadow State & VM-Entry Invariant Validator
// ---------------------------------------------------------------------------

/// Returns true iff `addr` is a 48-bit x86_64 canonical virtual address.
bool IsCanonicalAddress(u64 addr);

struct VmxFixedCaps
{
    u64 cr0_fixed0;
    u64 cr0_fixed1;
    u64 cr4_fixed0;
    u64 cr4_fixed1;
    u8 max_phys_addr_bits;

    static constexpr VmxFixedCaps DefaultX86_64()
    {
        return VmxFixedCaps{
            kCr0Pe | kCr0Ne | kCr0Pg, // cr0_fixed0 (without unrestricted guest)
            0x00000000FFFFFFFFULL,    // cr0_fixed1
            kCr4Vmxe,                 // cr4_fixed0
            0x0000000000372FFFULL,    // cr4_fixed1
            48u,                      // max_phys_addr_bits
        };
    }
};

struct VmcsShadowState
{
    u32 pin_based_ctls = 0u;
    u32 cpu_based_ctls = 0u;
    u32 secondary_cpu_based_ctls = 0u;
    u32 vm_exit_ctls = 0u;
    u32 vm_entry_ctls = 0u;
    u16 vpid = 0u;
    u64 ept_pointer = 0ULL;

    u64 guest_cr0 = 0ULL;
    u64 guest_cr3 = 0ULL;
    u64 guest_cr4 = 0ULL;
    u64 guest_efer = 0ULL;
    u64 guest_rip = 0ULL;
    u64 guest_rsp = 0ULL;
    u64 guest_rflags = kRflagsFixed1;
    u64 guest_gdtr_base = 0ULL;
    u64 guest_idtr_base = 0ULL;
    u64 vmcs_link_pointer = 0xFFFFFFFFFFFFFFFFULL;
    u16 guest_cs_selector = 0u;
    u32 guest_cs_access_rights = 0u;
};

enum class VmcsValidationError : u8
{
    Ok = 0u,
    Cr0Fixed0Violation,
    Cr0Fixed1Violation,
    Cr0PgWithoutPe,
    Cr4Fixed0Violation,
    Cr4Fixed1Violation,
    Ia32eRequiresPgAndPae,
    EferLmaLmeMismatch,
    CsLongAndDefaultBothSet,
    NonCanonicalRip,
    NonCanonicalRsp,
    NonCanonicalGdtrBase,
    NonCanonicalIdtrBase,
    ZeroVpidWhenEnabled,
    InvalidEptPointer,
    Cr3ExceedsPhysWidth,
    InvalidRflags,
    InvalidVmcsLinkPointer,
};

/// Verify VM-entry guest-state and execution-control invariants on a shadow VMCS.
VmcsValidationError ValidateVmcsEntry(const VmcsShadowState& state,
                                      const VmxFixedCaps& caps = VmxFixedCaps::DefaultX86_64());

// ---------------------------------------------------------------------------
// 4. Intel VT-x VM-Exit Reason & Qualification Decoder
// ---------------------------------------------------------------------------

inline constexpr u32 kVmxExitReasonMask = 0x0000FFFFu;
inline constexpr u32 kVmxExitReasonVmEntryFailBit = 0x80000000u;

inline constexpr u16 kVmxExitExceptionNmi = 0u;
inline constexpr u16 kVmxExitExternalIntr = 1u;
inline constexpr u16 kVmxExitTripleFault = 2u;
inline constexpr u16 kVmxExitCpuid = 10u;
inline constexpr u16 kVmxExitHlt = 12u;
inline constexpr u16 kVmxExitVmcall = 18u;
inline constexpr u16 kVmxExitCrAccess = 28u;
inline constexpr u16 kVmxExitIoInstruction = 30u;
inline constexpr u16 kVmxExitRdmsr = 31u;
inline constexpr u16 kVmxExitWrmsr = 32u;
inline constexpr u16 kVmxExitEntryFailGuestState = 33u;
inline constexpr u16 kVmxExitEntryFailMsrLoading = 34u;
inline constexpr u16 kVmxExitEptViolation = 48u;
inline constexpr u16 kVmxExitEptMisconfig = 49u;
inline constexpr u16 kVmxExitXsetbv = 55u;

enum class VmxExitKind : u8
{
    Unknown = 0u,
    ExceptionNmi,
    ExternalInterrupt,
    TripleFault,
    Cpuid,
    Hlt,
    Vmcall,
    CrAccess,
    IoInstruction,
    Rdmsr,
    Wrmsr,
    EptViolation,
    EptMisconfig,
    Xsetbv,
    VmEntryFailure,
};

struct VmxIoExitInfo
{
    u16 port = 0u;
    u8 access_bytes = 0u; // 1, 2, or 4 (0 if reserved encoding)
    bool is_in = false;
    bool is_string = false;
    bool is_rep = false;
    bool is_imm = false;
};

struct VmxEptViolationInfo
{
    u64 guest_phys_addr = 0ULL;
    bool read = false;
    bool write = false;
    bool exec = false;
    bool ept_readable = false;
    bool ept_writable = false;
    bool ept_executable = false;
    bool ept_user_exec = false;
    bool present = false;
    bool gla_valid = false;
    bool gpa_translation = false;
};

enum class VmxCrAccessType : u8
{
    MovToCr = 0u,
    MovFromCr = 1u,
    Clts = 2u,
    Lmsw = 3u,
};

struct VmxCrAccessInfo
{
    u8 cr_number = 0u;
    VmxCrAccessType access_type = VmxCrAccessType::MovToCr;
    u8 gpr = 0u;
    bool lmsw_mem_operand = false;
    u16 lmsw_source_data = 0u;
};

struct VmxDecodedExit
{
    VmxExitKind kind = VmxExitKind::Unknown;
    u16 basic_reason = 0u;
    bool vm_entry_failure = false;
    u32 instruction_len = 0u;
    u64 raw_qualification = 0ULL;
    VmxIoExitInfo io{};
    VmxEptViolationInfo ept{};
    VmxCrAccessInfo cr{};
};

/// Decode an Intel VM-exit reason and exit qualification word into structured form.
VmxDecodedExit DecodeVmxExit(u32 exit_reason, u64 exit_qualification, u64 guest_phys_addr = 0ULL,
                             u32 instruction_len = 0u);

// ---------------------------------------------------------------------------
// 5. AMD-V (SVM) VMCB Layout Contracts (AMD64 APM Vol. 2 Appendix B)
// ---------------------------------------------------------------------------

// VmcbControlArea::intercept_misc1 (offset 0x00C) bits
inline constexpr u32 kSvmInterceptIntr = 1u << 0;
inline constexpr u32 kSvmInterceptNmi = 1u << 1;
inline constexpr u32 kSvmInterceptCpuid = 1u << 18;
inline constexpr u32 kSvmInterceptHlt = 1u << 24;
inline constexpr u32 kSvmInterceptIoio = 1u << 27;
inline constexpr u32 kSvmInterceptMsr = 1u << 28;
inline constexpr u32 kSvmInterceptShutdown = 1u << 31;

// VmcbControlArea::intercept_misc2 (offset 0x010) bits
inline constexpr u32 kSvmInterceptVmrun = 1u << 0;
inline constexpr u32 kSvmInterceptVmmcall = 1u << 1;
inline constexpr u32 kSvmInterceptVmload = 1u << 2;
inline constexpr u32 kSvmInterceptVmsave = 1u << 3;
inline constexpr u32 kSvmInterceptXsetbv = 1u << 13;

inline constexpr u64 kSvmNpEnableBit = 1ULL << 0;

struct VmcbSeg
{
    u16 selector;
    u16 attrib;
    u32 limit;
    u64 base;
};

static_assert(sizeof(VmcbSeg) == 16u, "VmcbSeg must be 16 bytes");

struct VmcbControlArea
{
    u16 intercept_cr_read;      // 0x000
    u16 intercept_cr_write;     // 0x002
    u16 intercept_dr_read;      // 0x004
    u16 intercept_dr_write;     // 0x006
    u32 intercept_exceptions;   // 0x008
    u32 intercept_misc1;        // 0x00C
    u32 intercept_misc2;        // 0x010
    u32 intercept_misc3;        // 0x014
    u8 reserved_018[0x24];      // 0x018..0x03B
    u16 pause_filter_threshold; // 0x03C
    u16 pause_filter_count;     // 0x03E
    u64 iopm_base_pa;           // 0x040
    u64 msrpm_base_pa;          // 0x048
    u64 tsc_offset;             // 0x050
    u32 guest_asid;             // 0x058
    u8 tlb_control;             // 0x05C
    u8 reserved_05d[3];         // 0x05D..0x05F
    u64 v_intr_ctrl;            // 0x060
    u64 interrupt_shadow;       // 0x068
    u64 exit_code;              // 0x070
    u64 exit_info1;             // 0x078
    u64 exit_info2;             // 0x080
    u64 exit_int_info;          // 0x088
    u64 np_enable;              // 0x090
    u64 avic_apic_bar;          // 0x098
    u64 ghcb_gpa;               // 0x0A0
    u64 event_inj;              // 0x0A8
    u64 n_cr3;                  // 0x0B0
    u64 lbr_virt_enable;        // 0x0B8
    u64 vmcb_clean;             // 0x0C0
    u64 next_rip;               // 0x0C8
    u8 num_bytes_fetched;       // 0x0D0
    u8 guest_ins_bytes[15];     // 0x0D1..0x0DF
    u64 avic_backing_page_pa;   // 0x0E0
    u64 reserved_0e8;           // 0x0E8
    u64 avic_logical_table_pa;  // 0x0F0
    u64 avic_physical_table_pa; // 0x0F8
    u8 reserved_100[0x300];     // 0x100..0x3FF
};

static_assert(sizeof(VmcbControlArea) == 0x400u, "VmcbControlArea must be 1024 bytes");
static_assert(__builtin_offsetof(VmcbControlArea, intercept_cr_read) == 0x000u, "VMCB offset mismatch");
static_assert(__builtin_offsetof(VmcbControlArea, intercept_exceptions) == 0x008u, "VMCB offset mismatch");
static_assert(__builtin_offsetof(VmcbControlArea, intercept_misc1) == 0x00Cu, "VMCB offset mismatch");
static_assert(__builtin_offsetof(VmcbControlArea, intercept_misc2) == 0x010u, "VMCB offset mismatch");
static_assert(__builtin_offsetof(VmcbControlArea, pause_filter_threshold) == 0x03Cu, "VMCB offset mismatch");
static_assert(__builtin_offsetof(VmcbControlArea, iopm_base_pa) == 0x040u, "VMCB offset mismatch");
static_assert(__builtin_offsetof(VmcbControlArea, msrpm_base_pa) == 0x048u, "VMCB offset mismatch");
static_assert(__builtin_offsetof(VmcbControlArea, tsc_offset) == 0x050u, "VMCB offset mismatch");
static_assert(__builtin_offsetof(VmcbControlArea, guest_asid) == 0x058u, "VMCB offset mismatch");
static_assert(__builtin_offsetof(VmcbControlArea, tlb_control) == 0x05Cu, "VMCB offset mismatch");
static_assert(__builtin_offsetof(VmcbControlArea, v_intr_ctrl) == 0x060u, "VMCB offset mismatch");
static_assert(__builtin_offsetof(VmcbControlArea, exit_code) == 0x070u, "VMCB offset mismatch");
static_assert(__builtin_offsetof(VmcbControlArea, exit_info1) == 0x078u, "VMCB offset mismatch");
static_assert(__builtin_offsetof(VmcbControlArea, exit_info2) == 0x080u, "VMCB offset mismatch");
static_assert(__builtin_offsetof(VmcbControlArea, np_enable) == 0x090u, "VMCB offset mismatch");
static_assert(__builtin_offsetof(VmcbControlArea, event_inj) == 0x0A8u, "VMCB offset mismatch");
static_assert(__builtin_offsetof(VmcbControlArea, n_cr3) == 0x0B0u, "VMCB offset mismatch");
static_assert(__builtin_offsetof(VmcbControlArea, vmcb_clean) == 0x0C0u, "VMCB offset mismatch");
static_assert(__builtin_offsetof(VmcbControlArea, next_rip) == 0x0C8u, "VMCB offset mismatch");

struct VmcbSaveArea
{
    VmcbSeg es;             // 0x000 (VMCB 0x400)
    VmcbSeg cs;             // 0x010 (VMCB 0x410)
    VmcbSeg ss;             // 0x020 (VMCB 0x420)
    VmcbSeg ds;             // 0x030 (VMCB 0x430)
    VmcbSeg fs;             // 0x040 (VMCB 0x440)
    VmcbSeg gs;             // 0x050 (VMCB 0x450)
    VmcbSeg gdtr;           // 0x060 (VMCB 0x460)
    VmcbSeg ldtr;           // 0x070 (VMCB 0x470)
    VmcbSeg idtr;           // 0x080 (VMCB 0x480)
    VmcbSeg tr;             // 0x090 (VMCB 0x490)
    u8 reserved_0a0[0x2B];  // 0x0A0..0x0CA
    u8 cpl;                 // 0x0CB (VMCB 0x4CB)
    u8 reserved_0cc[4];     // 0x0CC..0x0CF
    u64 efer;               // 0x0D0 (VMCB 0x4D0)
    u8 reserved_0d8[0x70];  // 0x0D8..0x147
    u64 cr4;                // 0x148 (VMCB 0x548)
    u64 cr3;                // 0x150 (VMCB 0x550)
    u64 cr0;                // 0x158 (VMCB 0x558)
    u64 dr7;                // 0x160 (VMCB 0x560)
    u64 dr6;                // 0x168 (VMCB 0x568)
    u64 rflags;             // 0x170 (VMCB 0x570)
    u64 rip;                // 0x178 (VMCB 0x578)
    u8 reserved_180[0x58];  // 0x180..0x1D7
    u64 rsp;                // 0x1D8 (VMCB 0x5D8)
    u8 reserved_1e0[0x18];  // 0x1E0..0x1F7
    u64 rax;                // 0x1F8 (VMCB 0x5F8)
    u64 star;               // 0x200 (VMCB 0x600)
    u64 lstar;              // 0x208 (VMCB 0x608)
    u64 cstar;              // 0x210 (VMCB 0x610)
    u64 sfmask;             // 0x218 (VMCB 0x618)
    u64 kernel_gs_base;     // 0x220 (VMCB 0x620)
    u64 sysenter_cs;        // 0x228 (VMCB 0x628)
    u64 sysenter_esp;       // 0x230 (VMCB 0x630)
    u64 sysenter_eip;       // 0x238 (VMCB 0x638)
    u64 cr2;                // 0x240 (VMCB 0x640)
    u8 reserved_248[0x20];  // 0x248..0x267
    u64 g_pat;              // 0x268 (VMCB 0x668)
    u64 dbgctl;             // 0x270 (VMCB 0x670)
    u64 br_from;            // 0x278 (VMCB 0x678)
    u64 br_to;              // 0x280 (VMCB 0x680)
    u64 last_excp_from;     // 0x288 (VMCB 0x688)
    u64 last_excp_to;       // 0x290 (VMCB 0x690)
    u8 reserved_298[0x968]; // 0x298..0xBFF
};

static_assert(sizeof(VmcbSaveArea) == 0xC00u, "VmcbSaveArea must be 3072 bytes");
static_assert(__builtin_offsetof(VmcbSaveArea, es) == 0x000u, "VmcbSaveArea offset mismatch");
static_assert(__builtin_offsetof(VmcbSaveArea, cs) == 0x010u, "VmcbSaveArea offset mismatch");
static_assert(__builtin_offsetof(VmcbSaveArea, gdtr) == 0x060u, "VmcbSaveArea offset mismatch");
static_assert(__builtin_offsetof(VmcbSaveArea, idtr) == 0x080u, "VmcbSaveArea offset mismatch");
static_assert(__builtin_offsetof(VmcbSaveArea, cpl) == 0x0CBu, "VmcbSaveArea offset mismatch");
static_assert(__builtin_offsetof(VmcbSaveArea, efer) == 0x0D0u, "VmcbSaveArea offset mismatch");
static_assert(__builtin_offsetof(VmcbSaveArea, cr4) == 0x148u, "VmcbSaveArea offset mismatch");
static_assert(__builtin_offsetof(VmcbSaveArea, cr3) == 0x150u, "VmcbSaveArea offset mismatch");
static_assert(__builtin_offsetof(VmcbSaveArea, cr0) == 0x158u, "VmcbSaveArea offset mismatch");
static_assert(__builtin_offsetof(VmcbSaveArea, dr7) == 0x160u, "VmcbSaveArea offset mismatch");
static_assert(__builtin_offsetof(VmcbSaveArea, rflags) == 0x170u, "VmcbSaveArea offset mismatch");
static_assert(__builtin_offsetof(VmcbSaveArea, rip) == 0x178u, "VmcbSaveArea offset mismatch");
static_assert(__builtin_offsetof(VmcbSaveArea, rsp) == 0x1D8u, "VmcbSaveArea offset mismatch");
static_assert(__builtin_offsetof(VmcbSaveArea, rax) == 0x1F8u, "VmcbSaveArea offset mismatch");
static_assert(__builtin_offsetof(VmcbSaveArea, star) == 0x200u, "VmcbSaveArea offset mismatch");
static_assert(__builtin_offsetof(VmcbSaveArea, cr2) == 0x240u, "VmcbSaveArea offset mismatch");
static_assert(__builtin_offsetof(VmcbSaveArea, g_pat) == 0x268u, "VmcbSaveArea offset mismatch");

struct alignas(4096) Vmcb
{
    VmcbControlArea control; // 0x000..0x3FF
    VmcbSaveArea save;       // 0x400..0xFFF
};

static_assert(sizeof(Vmcb) == 4096u, "Vmcb must be exactly 4 KiB");
static_assert(alignof(Vmcb) == 4096u, "Vmcb must be 4 KiB-aligned");
static_assert(__builtin_offsetof(Vmcb, save) == 0x400u, "Vmcb save area must begin at offset 0x400");

// ---------------------------------------------------------------------------
// 6. AMD-V VMCB Validation & #VMEXIT Decoder
// ---------------------------------------------------------------------------

enum class VmcbValidationError : u8
{
    Ok = 0u,
    ZeroAsid,
    AsidOutOfRange,
    VmrunNotIntercepted,
    MisalignedIopm,
    MisalignedMsrpm,
    InvalidNestedCr3,
    InvalidNpEnable,
    EferSvmeClear,
    Cr0PgWithoutPe,
    EferLmaLmeMismatch,
    NonCanonicalRip,
    NonCanonicalRsp,
    NonCanonicalGdtrBase,
    NonCanonicalIdtrBase,
};

/// Validate VMCB control-area invariants (non-zero ASID, mandatory VMRUN intercept,
/// IOPM/MSRPM alignment when intercepts are active, and `n_cr3` when NP is enabled).
VmcbValidationError VmcbValidateControl(const VmcbControlArea& ctl, u32 max_asid = 0u, u8 max_phys_addr_bits = 48u);

/// Validate VMCB state-save invariants (EFER.SVME, CR0.PG/PE, EFER.LMA/LME, canonical bases/RIP/RSP).
VmcbValidationError VmcbValidateState(const VmcbSaveArea& save);

/// Validate both control and state-save areas of a full VMCB.
VmcbValidationError VmcbValidate(const Vmcb& vmcb, u32 max_asid = 0u, u8 max_phys_addr_bits = 48u);

// AMD64 APM Vol. 2 Appendix C #VMEXIT codes
inline constexpr u64 kSvmExitCr0Read = 0x000ULL;
inline constexpr u64 kSvmExitCr15Read = 0x00FULL;
inline constexpr u64 kSvmExitCr0Write = 0x010ULL;
inline constexpr u64 kSvmExitCr15Write = 0x01FULL;
inline constexpr u64 kSvmExitExcpBase = 0x040ULL;
inline constexpr u64 kSvmExitExcpLast = 0x05FULL;
inline constexpr u64 kSvmExitIntr = 0x060ULL;
inline constexpr u64 kSvmExitNmi = 0x061ULL;
inline constexpr u64 kSvmExitCpuid = 0x072ULL;
inline constexpr u64 kSvmExitHlt = 0x078ULL;
inline constexpr u64 kSvmExitIoio = 0x07BULL;
inline constexpr u64 kSvmExitMsr = 0x07CULL;
inline constexpr u64 kSvmExitShutdown = 0x07FULL;
inline constexpr u64 kSvmExitVmrun = 0x080ULL;
inline constexpr u64 kSvmExitVmmcall = 0x081ULL;
inline constexpr u64 kSvmExitNpf = 0x400ULL;
inline constexpr u64 kSvmExitInvalid = 0xFFFFFFFFFFFFFFFFULL;

enum class SvmExitKind : u8
{
    Unknown = 0u,
    Invalid,
    Cpuid,
    Hlt,
    Ioio,
    Rdmsr,
    Wrmsr,
    Vmrun,
    Vmmcall,
    CrRead,
    CrWrite,
    Exception,
    Intr,
    Nmi,
    Shutdown,
    NestedPageFault,
};

struct SvmIoExitInfo
{
    u16 port = 0u;
    u8 access_bytes = 0u; // 1, 2, or 4
    bool is_in = false;
    bool is_string = false;
    bool is_rep = false;
    u64 next_rip = 0ULL;
};

struct SvmNpfInfo
{
    u64 fault_gpa = 0ULL;
    bool present = false;
    bool write = false;
    bool user = false;
    bool reserved_bit = false;
    bool exec = false;
    bool final_gpa = false;
    bool guest_page_table = false;
};

struct SvmDecodedExit
{
    SvmExitKind kind = SvmExitKind::Unknown;
    u64 raw_exit_code = 0ULL;
    u64 exit_info1 = 0ULL;
    u64 exit_info2 = 0ULL;
    u8 cr_number = 0u;
    u8 exception_vector = 0u;
    SvmIoExitInfo io{};
    SvmNpfInfo npf{};
};

/// Decode an AMD-V `#VMEXIT` code, `EXITINFO1`, and `EXITINFO2` into structured form.
SvmDecodedExit DecodeSvmExit(u64 exit_code, u64 exit_info1, u64 exit_info2);

// ---------------------------------------------------------------------------
// 7. Boot Self-Test
// ---------------------------------------------------------------------------

/// Exercise VMX control adjustment, VMCS validation, VMX/SVM exit decoding,
/// VMCB contracts, and 4-level EPT/NPT mapping/translation/splitting/unmap.
/// Emits `[hypervisor-selftest] PASS (...)` or `FAIL (...)` + `KBP_PROBE_V(..., 0x200Cu)`.
void HypervisorSelfTest();

} // namespace duetos::virt
