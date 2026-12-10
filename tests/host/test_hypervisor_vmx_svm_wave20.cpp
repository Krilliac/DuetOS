// tests/host/test_hypervisor_vmx_svm_wave20.cpp
//
// Wave 20 Track 12 hosted unit tests for freestanding Intel VT-x + AMD-V +
// 4-Level EPT/NPT Hypervisor Core:
//   1. VMX control MSR adjustment (`AdjustVmxControls`) & conflict rejection
//   2. VMCS field encodings & `VmcsShadowState` VM-entry invariant validation
//   3. Intel VMX VM-exit reason & qualification decoding (`DecodeVmxExit`)
//   4. AMD-V VMCB layout contracts, `VmcbValidateControl`/`State`, & `#VMEXIT` decoding
//   5. 4-Level Intel EPT & AMD NPT mapping (4 KiB / 2 MiB), splitting, W^X,
//      permission faults, A/D tracking, unmap reclamation, & OOM unwinding
//   6. Boot self-test `HypervisorSelfTest()` serial output verification

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "virt/ept_npt.h"
#include "virt/vmx_svm.h"

#include <cstring>
#include <string>

namespace
{

using namespace duetos;
using namespace duetos::virt;

// Kept in static storage so host stack frames also remain small.
EptPagePool g_pool{};
Vmcb g_vmcb{};

VmcsShadowState MakeValidIa32eVmcs()
{
    VmcsShadowState s{};
    s.pin_based_ctls = kVmxPinExtIntrExiting | kVmxPinNmiExiting;
    s.cpu_based_ctls = kVmxProcHltExiting | kVmxProcActivateSecondary;
    s.secondary_cpu_based_ctls = kVmxSecProcEnableEpt | kVmxSecProcEnableVpid;
    s.vm_exit_ctls = kVmxExitHostAddrSpaceSize | kVmxExitSaveIa32Efer | kVmxExitLoadIa32Efer;
    s.vm_entry_ctls = kVmxEntryIa32eGuest | kVmxEntryLoadIa32Efer;
    s.vpid = 7u;
    s.ept_pointer = MakeEptPointer(0x00400000ULL, EptMemType::WriteBack, true);
    s.guest_cr0 = kCr0Pe | kCr0Ne | kCr0Pg;
    s.guest_cr3 = 0x00200000ULL;
    s.guest_cr4 = kCr4Pae | kCr4Vmxe;
    s.guest_efer = kEferLme | kEferLma | kEferNxe;
    s.guest_rip = 0xFFFFFFFF80100000ULL;
    s.guest_rsp = 0xFFFFFFFF80200000ULL;
    s.guest_rflags = kRflagsFixed1 | (1ULL << 9); // IF=1, bit 1=1
    s.guest_gdtr_base = 0xFFFFFFFF80300000ULL;
    s.guest_idtr_base = 0xFFFFFFFF80301000ULL;
    s.vmcs_link_pointer = 0xFFFFFFFFFFFFFFFFULL;
    s.guest_cs_selector = 0x0008u;
    s.guest_cs_access_rights = kSegArLongModeBit;
    return s;
}

void ResetValidVmcb(Vmcb* vmcb)
{
    std::memset(vmcb, 0, sizeof(*vmcb));
    vmcb->control.guest_asid = 1u;
    vmcb->control.intercept_misc1 = kSvmInterceptCpuid | kSvmInterceptHlt | kSvmInterceptIoio | kSvmInterceptMsr;
    vmcb->control.intercept_misc2 = kSvmInterceptVmrun | kSvmInterceptVmmcall;
    vmcb->control.iopm_base_pa = 0x00100000ULL;
    vmcb->control.msrpm_base_pa = 0x00104000ULL;
    vmcb->control.np_enable = kSvmNpEnableBit;
    vmcb->control.n_cr3 = MakeNptCr3(0x00200000ULL);

    vmcb->save.efer = kEferSvme | kEferLme | kEferLma | kEferNxe;
    vmcb->save.cr0 = kCr0Pe | kCr0Pg;
    vmcb->save.cr4 = kCr4Pae;
    vmcb->save.cr3 = 0x00300000ULL;
    vmcb->save.rflags = kRflagsFixed1;
    vmcb->save.rip = 0xFFFFFFFF80001000ULL;
    vmcb->save.rsp = 0xFFFFFFFF80008000ULL;
    vmcb->save.gdtr.base = 0xFFFFFFFF80010000ULL;
    vmcb->save.idtr.base = 0xFFFFFFFF80011000ULL;
}

// ===========================================================================
// 1. VMX Control MSR Adjustment
// ===========================================================================

void TestVmxControlAdjustment()
{
    // Realistic IA32_VMX_TRUE_PROCBASED_CTLS capability MSR:
    //   allowed0 (must-be-1) = 0x04006172 (CR3-load/store bits 15-16 are flexible in TRUE MSR)
    //   allowed1 (can-be-1)  = 0xFFF9FFFE
    const u64 cap_msr = (0xFFF9FFFEULL << 32u) | 0x04006172ULL;
    u32 out = 0u;

    // Valid request: set HLT + secondary controls, explicitly clear unconditional I/O & CR3-load.
    const u32 req1 = kVmxProcHltExiting | kVmxProcActivateSecondary | kVmxProcUseMsrBitmaps;
    const u32 req0 = kVmxProcUncondIoExiting | kVmxProcCr3LoadExiting;
    EXPECT_TRUE(AdjustVmxControls(req1, req0, cap_msr, &out));
    EXPECT_EQ(out & req1, req1);
    EXPECT_EQ(out & req0, 0u);
    EXPECT_EQ(out & 0x04006172u, 0x04006172u);
    EXPECT_EQ(out & ~0xFFF9FFFEu, 0u);
    // Legacy IA32_VMX_PROCBASED_CTLS marks CR3-load exiting (bit 15) must-be-1, so clearing it fails.
    const u64 legacy_cap_msr = (0xFFF9FFFEULL << 32u) | 0x0401E172ULL;
    EXPECT_FALSE(AdjustVmxControls(req1, req0, legacy_cap_msr, &out));
    // Unrequested flexible bit (bit 9 INVLPG exiting) defaults to 0.
    EXPECT_EQ(out & kVmxProcInvlpgExiting, 0u);

    // Secondary controls MSR (allowed0 == 0, allowed1 == EPT | VPID | RDTSCP).
    const u64 sec_cap = static_cast<u64>(kVmxSecProcEnableEpt | kVmxSecProcEnableVpid | kVmxSecProcEnableRdtscp) << 32u;
    EXPECT_TRUE(
        AdjustVmxControls(kVmxSecProcEnableEpt | kVmxSecProcEnableVpid, kVmxSecProcEnableRdtscp, sec_cap, &out));
    EXPECT_EQ(out, kVmxSecProcEnableEpt | kVmxSecProcEnableVpid);

    // Requesting unsupported secondary bit (Unrestricted Guest) must fail.
    EXPECT_FALSE(AdjustVmxControls(kVmxSecProcUnrestrictedGuest, 0u, sec_cap, &out));

    // Conflict: requesting 1 on a must-be-0 bit (bit 0 of cap_msr).
    EXPECT_FALSE(AdjustVmxControls(1u << 0, 0u, cap_msr, &out));

    // Conflict: requesting 0 on a must-be-1 bit (bit 1 of cap_msr).
    EXPECT_FALSE(AdjustVmxControls(0u, 1u << 1, cap_msr, &out));

    // Conflict: caller requests same bit as both 1 and 0.
    EXPECT_FALSE(AdjustVmxControls(kVmxProcHltExiting, kVmxProcHltExiting, cap_msr, &out));

    // Conflict: corrupt capability MSR where bit 4 must be 1 AND cannot be 1.
    const u64 corrupt_msr = (0xFFFFFFEFULL << 32u) | 0x00000010ULL;
    EXPECT_FALSE(AdjustVmxControls(0u, 0u, corrupt_msr, &out));

    // Null output pointer rejected.
    EXPECT_FALSE(AdjustVmxControls(0u, 0u, cap_msr, nullptr));
}

// ===========================================================================
// 2. VMCS Field Encodings & Entry Invariant Validation
// ===========================================================================

void TestVmcsEncodingsAndValidation()
{
    // Verify exact Intel SDM Vol. 3D Appendix B VMCS field encodings.
    EXPECT_EQ(VmcsFieldCode(VmcsField::Vpid), 0x0000u);
    EXPECT_EQ(VmcsFieldCode(VmcsField::EptPointer), 0x201Au);
    EXPECT_EQ(VmcsFieldCode(VmcsField::GuestPhysAddr), 0x2400u);
    EXPECT_EQ(VmcsFieldCode(VmcsField::VmcsLinkPointer), 0x2800u);
    EXPECT_EQ(VmcsFieldCode(VmcsField::GuestIa32Efer), 0x2806u);
    EXPECT_EQ(VmcsFieldCode(VmcsField::PinBasedCtls), 0x4000u);
    EXPECT_EQ(VmcsFieldCode(VmcsField::CpuBasedCtls), 0x4002u);
    EXPECT_EQ(VmcsFieldCode(VmcsField::SecondaryCpuBasedCtls), 0x401Eu);
    EXPECT_EQ(VmcsFieldCode(VmcsField::ExitReason), 0x4402u);
    EXPECT_EQ(VmcsFieldCode(VmcsField::ExitQualification), 0x6400u);
    EXPECT_EQ(VmcsFieldCode(VmcsField::GuestCr0), 0x6800u);
    EXPECT_EQ(VmcsFieldCode(VmcsField::GuestCr3), 0x6802u);
    EXPECT_EQ(VmcsFieldCode(VmcsField::GuestCr4), 0x6804u);
    EXPECT_EQ(VmcsFieldCode(VmcsField::GuestRsp), 0x681Cu);
    EXPECT_EQ(VmcsFieldCode(VmcsField::GuestRip), 0x681Eu);

    // Baseline valid IA-32e guest passes.
    const VmcsShadowState base = MakeValidIa32eVmcs();
    EXPECT_EQ(ValidateVmcsEntry(base), VmcsValidationError::Ok);

    // CR0 fixed0 violation (missing NE bit).
    {
        VmcsShadowState s = base;
        s.guest_cr0 &= ~kCr0Ne;
        EXPECT_EQ(ValidateVmcsEntry(s), VmcsValidationError::Cr0Fixed0Violation);
    }

    // CR0 fixed1 violation (upper bit 32 set).
    {
        VmcsShadowState s = base;
        s.guest_cr0 |= (1ULL << 32);
        EXPECT_EQ(ValidateVmcsEntry(s), VmcsValidationError::Cr0Fixed1Violation);
    }

    // Unrestricted guest allows PE=0, PG=0 for non-IA-32e real-mode entry,
    // but still rejects PG=1 without PE=1.
    {
        VmcsShadowState s = base;
        s.secondary_cpu_based_ctls |= kVmxSecProcUnrestrictedGuest;
        s.vm_entry_ctls &= ~kVmxEntryIa32eGuest;
        s.guest_cr0 = kCr0Ne;
        s.guest_efer = 0ULL;
        s.guest_rip = 0x00007C00ULL;
        s.guest_rsp = 0x00007000ULL;
        EXPECT_EQ(ValidateVmcsEntry(s), VmcsValidationError::Ok);

        s.guest_cr0 = kCr0Ne | kCr0Pg; // PG without PE
        EXPECT_EQ(ValidateVmcsEntry(s), VmcsValidationError::Cr0PgWithoutPe);
    }

    // CR4 fixed0 / fixed1 violations.
    {
        VmcsShadowState s = base;
        s.guest_cr4 &= ~kCr4Vmxe;
        EXPECT_EQ(ValidateVmcsEntry(s), VmcsValidationError::Cr4Fixed0Violation);

        s = base;
        s.guest_cr4 |= (1ULL << 40);
        EXPECT_EQ(ValidateVmcsEntry(s), VmcsValidationError::Cr4Fixed1Violation);
    }

    // IA-32e requires CR4.PAE and EFER.LMA + EFER.LME.
    {
        VmcsShadowState s = base;
        s.guest_cr4 &= ~kCr4Pae;
        EXPECT_EQ(ValidateVmcsEntry(s), VmcsValidationError::Ia32eRequiresPgAndPae);

        s = base;
        s.guest_efer &= ~kEferLma;
        EXPECT_EQ(ValidateVmcsEntry(s), VmcsValidationError::EferLmaLmeMismatch);

        s = base;
        s.guest_efer &= ~kEferLme;
        EXPECT_EQ(ValidateVmcsEntry(s), VmcsValidationError::EferLmaLmeMismatch);

        // Non-IA-32e with LMA=1 or PG+LME=1 must fail.
        s = base;
        s.vm_entry_ctls &= ~kVmxEntryIa32eGuest;
        s.guest_rip = 0x00100000ULL;
        EXPECT_EQ(ValidateVmcsEntry(s), VmcsValidationError::EferLmaLmeMismatch);

        s.guest_efer = kEferLme; // PG=1 && LME=1 while !ia32e
        EXPECT_EQ(ValidateVmcsEntry(s), VmcsValidationError::EferLmaLmeMismatch);

        s.guest_efer = 0ULL; // valid 32-bit protected mode with paging
        EXPECT_EQ(ValidateVmcsEntry(s), VmcsValidationError::Ok);
    }

    // CS L=1 and D=1 simultaneously set in IA-32e mode.
    {
        VmcsShadowState s = base;
        s.guest_cs_access_rights = kSegArLongModeBit | kSegArDefaultOpBit;
        EXPECT_EQ(ValidateVmcsEntry(s), VmcsValidationError::CsLongAndDefaultBothSet);
    }

    // Non-canonical RIP, RSP, GDTR.base, IDTR.base.
    {
        VmcsShadowState s = base;
        s.guest_rip = 0x0000800000000000ULL;
        EXPECT_EQ(ValidateVmcsEntry(s), VmcsValidationError::NonCanonicalRip);

        s = base;
        s.guest_rsp = 0xFFFE000000000000ULL;
        EXPECT_EQ(ValidateVmcsEntry(s), VmcsValidationError::NonCanonicalRsp);

        s = base;
        s.guest_gdtr_base = 0x0001000000000000ULL;
        EXPECT_EQ(ValidateVmcsEntry(s), VmcsValidationError::NonCanonicalGdtrBase);

        s = base;
        s.guest_idtr_base = 0x8000000000000000ULL;
        EXPECT_EQ(ValidateVmcsEntry(s), VmcsValidationError::NonCanonicalIdtrBase);
    }

    // VPID == 0 rejected when VPID enabled, accepted when VPID disabled.
    {
        VmcsShadowState s = base;
        s.vpid = 0u;
        EXPECT_EQ(ValidateVmcsEntry(s), VmcsValidationError::ZeroVpidWhenEnabled);

        s.secondary_cpu_based_ctls &= ~kVmxSecProcEnableVpid;
        EXPECT_EQ(ValidateVmcsEntry(s), VmcsValidationError::Ok);
    }

    // Invalid EPTP rejected when EPT enabled.
    {
        VmcsShadowState s = base;
        s.ept_pointer = 0x00400002ULL; // invalid memory type 2 + walk-len 0
        EXPECT_EQ(ValidateVmcsEntry(s), VmcsValidationError::InvalidEptPointer);
    }

    // CR3 physical width, RFLAGS reserved bits, VMCS link pointer.
    {
        VmcsShadowState s = base;
        s.guest_cr3 = 1ULL << 50;
        EXPECT_EQ(ValidateVmcsEntry(s), VmcsValidationError::Cr3ExceedsPhysWidth);

        s = base;
        s.guest_rflags = 0ULL; // bit 1 missing
        EXPECT_EQ(ValidateVmcsEntry(s), VmcsValidationError::InvalidRflags);

        s = base;
        s.guest_rflags = kRflagsFixed1 | (1ULL << 3); // reserved bit 3 set
        EXPECT_EQ(ValidateVmcsEntry(s), VmcsValidationError::InvalidRflags);

        s = base;
        s.vmcs_link_pointer = 0x00100123ULL; // misaligned
        EXPECT_EQ(ValidateVmcsEntry(s), VmcsValidationError::InvalidVmcsLinkPointer);
    }
}

// ===========================================================================
// 3. Intel VMX Exit Reason & Qualification Decoder
// ===========================================================================

void TestVmxExitDecoder()
{
    // CPUID, HLT, RDMSR, WRMSR, VMCALL.
    {
        const VmxDecodedExit cpuid = DecodeVmxExit(kVmxExitCpuid, 0ULL, 0ULL, 2u);
        EXPECT_EQ(cpuid.kind, VmxExitKind::Cpuid);
        EXPECT_EQ(cpuid.basic_reason, kVmxExitCpuid);
        EXPECT_EQ(cpuid.instruction_len, 2u);
        EXPECT_FALSE(cpuid.vm_entry_failure);

        EXPECT_EQ(DecodeVmxExit(kVmxExitHlt, 0ULL, 0ULL, 1u).kind, VmxExitKind::Hlt);
        EXPECT_EQ(DecodeVmxExit(kVmxExitRdmsr, 0ULL, 0ULL, 2u).kind, VmxExitKind::Rdmsr);
        EXPECT_EQ(DecodeVmxExit(kVmxExitWrmsr, 0ULL, 0ULL, 2u).kind, VmxExitKind::Wrmsr);
        EXPECT_EQ(DecodeVmxExit(kVmxExitVmcall, 0ULL, 0ULL, 3u).kind, VmxExitKind::Vmcall);
    }

    // IOIO: 2-byte REP INSW from port 0x1F0 (DX-encoded).
    {
        const u64 qual = (0x01F0ULL << 16u) | (1ULL << 5) | (1ULL << 4) | (1ULL << 3) | 1ULL;
        const VmxDecodedExit ex = DecodeVmxExit(kVmxExitIoInstruction, qual, 0ULL, 2u);
        EXPECT_EQ(ex.kind, VmxExitKind::IoInstruction);
        EXPECT_EQ(ex.io.port, 0x01F0u);
        EXPECT_EQ(ex.io.access_bytes, 2u);
        EXPECT_TRUE(ex.io.is_in);
        EXPECT_TRUE(ex.io.is_string);
        EXPECT_TRUE(ex.io.is_rep);
        EXPECT_FALSE(ex.io.is_imm);
    }

    // IOIO: 4-byte OUT to port 0xCF8 via DX.
    {
        const u64 qual = (0x0CF8ULL << 16u) | 3ULL;
        const VmxDecodedExit ex = DecodeVmxExit(kVmxExitIoInstruction, qual, 0ULL, 1u);
        EXPECT_EQ(ex.kind, VmxExitKind::IoInstruction);
        EXPECT_EQ(ex.io.port, 0x0CF8u);
        EXPECT_EQ(ex.io.access_bytes, 4u);
        EXPECT_FALSE(ex.io.is_in);
        EXPECT_FALSE(ex.io.is_string);
        EXPECT_FALSE(ex.io.is_rep);
        EXPECT_FALSE(ex.io.is_imm);
    }

    // EPT Violation: instruction fetch on RW (non-executable) present page.
    {
        const u64 qual =
            kEptFaultExec | kEptFaultEntryRead | kEptFaultEntryWrite | kEptFaultGlaValid | kEptFaultGpaTranslation;
        const VmxDecodedExit ex = DecodeVmxExit(kVmxExitEptViolation, qual, 0x00123000ULL, 0u);
        EXPECT_EQ(ex.kind, VmxExitKind::EptViolation);
        EXPECT_EQ(ex.ept.guest_phys_addr, 0x00123000ULL);
        EXPECT_FALSE(ex.ept.read);
        EXPECT_FALSE(ex.ept.write);
        EXPECT_TRUE(ex.ept.exec);
        EXPECT_TRUE(ex.ept.ept_readable);
        EXPECT_TRUE(ex.ept.ept_writable);
        EXPECT_FALSE(ex.ept.ept_executable);
        EXPECT_TRUE(ex.ept.present);
        EXPECT_TRUE(ex.ept.gla_valid);
        EXPECT_TRUE(ex.ept.gpa_translation);
    }

    // EPT Violation: read on non-present page.
    {
        const u64 qual = kEptFaultRead | kEptFaultGlaValid | kEptFaultGpaTranslation;
        const VmxDecodedExit ex = DecodeVmxExit(kVmxExitEptViolation, qual, 0xFEE00000ULL, 0u);
        EXPECT_EQ(ex.kind, VmxExitKind::EptViolation);
        EXPECT_TRUE(ex.ept.read);
        EXPECT_FALSE(ex.ept.present);
        EXPECT_EQ(ex.ept.guest_phys_addr, 0xFEE00000ULL);
    }

    // CR Access: MOV CR3, RAX (cr=3, type=MovToCr, gpr=0) & MOV RDX, CR0 (cr=0, type=MovFromCr, gpr=2).
    {
        const u64 q_to_cr3 = 3ULL | (0ULL << 4u) | (0ULL << 8u);
        const VmxDecodedExit ex1 = DecodeVmxExit(kVmxExitCrAccess, q_to_cr3, 0ULL, 3u);
        EXPECT_EQ(ex1.kind, VmxExitKind::CrAccess);
        EXPECT_EQ(ex1.cr.cr_number, 3u);
        EXPECT_EQ(ex1.cr.access_type, VmxCrAccessType::MovToCr);
        EXPECT_EQ(ex1.cr.gpr, 0u);

        const u64 q_from_cr0 = 0ULL | (1ULL << 4u) | (2ULL << 8u);
        const VmxDecodedExit ex2 = DecodeVmxExit(kVmxExitCrAccess, q_from_cr0, 0ULL, 3u);
        EXPECT_EQ(ex2.kind, VmxExitKind::CrAccess);
        EXPECT_EQ(ex2.cr.cr_number, 0u);
        EXPECT_EQ(ex2.cr.access_type, VmxCrAccessType::MovFromCr);
        EXPECT_EQ(ex2.cr.gpr, 2u);

        const u64 q_lmsw = 0ULL | (3ULL << 4u) | (1ULL << 6u) | (0x0031ULL << 16u);
        const VmxDecodedExit ex3 = DecodeVmxExit(kVmxExitCrAccess, q_lmsw, 0ULL, 3u);
        EXPECT_EQ(ex3.cr.access_type, VmxCrAccessType::Lmsw);
        EXPECT_TRUE(ex3.cr.lmsw_mem_operand);
        EXPECT_EQ(ex3.cr.lmsw_source_data, 0x0031u);
    }

    // VM-entry failure bit 31 overrides basic reason classification.
    {
        const VmxDecodedExit fail = DecodeVmxExit(kVmxExitReasonVmEntryFailBit | kVmxExitEntryFailGuestState, 0ULL);
        EXPECT_EQ(fail.kind, VmxExitKind::VmEntryFailure);
        EXPECT_TRUE(fail.vm_entry_failure);
        EXPECT_EQ(fail.basic_reason, kVmxExitEntryFailGuestState);
    }
}

// ===========================================================================
// 4. AMD-V VMCB Layout, Validation & #VMEXIT Decoder
// ===========================================================================

void TestSvmVmcbAndExitDecoder()
{
    // Runtime confirmation of key AMD64 APM Vol. 2 Appendix B offsets.
    EXPECT_EQ(sizeof(VmcbControlArea), 0x400u);
    EXPECT_EQ(sizeof(VmcbSaveArea), 0xC00u);
    EXPECT_EQ(sizeof(Vmcb), 0x1000u);
    const usize save_off = __builtin_offsetof(Vmcb, save);
    EXPECT_EQ(save_off, 0x400u);
    EXPECT_EQ(__builtin_offsetof(VmcbControlArea, guest_asid), 0x058u);
    EXPECT_EQ(__builtin_offsetof(VmcbControlArea, exit_code), 0x070u);
    EXPECT_EQ(__builtin_offsetof(VmcbControlArea, np_enable), 0x090u);
    EXPECT_EQ(__builtin_offsetof(VmcbControlArea, n_cr3), 0x0B0u);
    EXPECT_EQ(save_off + __builtin_offsetof(VmcbSaveArea, efer), 0x4D0u);
    EXPECT_EQ(save_off + __builtin_offsetof(VmcbSaveArea, cr4), 0x548u);
    EXPECT_EQ(save_off + __builtin_offsetof(VmcbSaveArea, cr3), 0x550u);
    EXPECT_EQ(save_off + __builtin_offsetof(VmcbSaveArea, cr0), 0x558u);
    EXPECT_EQ(save_off + __builtin_offsetof(VmcbSaveArea, rip), 0x578u);
    EXPECT_EQ(save_off + __builtin_offsetof(VmcbSaveArea, rsp), 0x5D8u);
    EXPECT_EQ(save_off + __builtin_offsetof(VmcbSaveArea, rax), 0x5F8u);

    ResetValidVmcb(&g_vmcb);
    EXPECT_EQ(VmcbValidate(g_vmcb, 64u), VmcbValidationError::Ok);

    // ASID == 0 rejected; ASID >= max_asid rejected.
    g_vmcb.control.guest_asid = 0u;
    EXPECT_EQ(VmcbValidateControl(g_vmcb.control, 64u), VmcbValidationError::ZeroAsid);
    g_vmcb.control.guest_asid = 64u;
    EXPECT_EQ(VmcbValidateControl(g_vmcb.control, 64u), VmcbValidationError::AsidOutOfRange);
    g_vmcb.control.guest_asid = 1u;

    // Missing VMRUN intercept bit rejected.
    g_vmcb.control.intercept_misc2 &= ~kSvmInterceptVmrun;
    EXPECT_EQ(VmcbValidateControl(g_vmcb.control, 64u), VmcbValidationError::VmrunNotIntercepted);
    g_vmcb.control.intercept_misc2 |= kSvmInterceptVmrun;

    // Misaligned IOPM / MSRPM rejected when respective intercepts are set.
    g_vmcb.control.iopm_base_pa = 0x00100080ULL;
    EXPECT_EQ(VmcbValidateControl(g_vmcb.control, 64u), VmcbValidationError::MisalignedIopm);
    g_vmcb.control.iopm_base_pa = 0x00100000ULL;

    g_vmcb.control.msrpm_base_pa = 0ULL;
    EXPECT_EQ(VmcbValidateControl(g_vmcb.control, 64u), VmcbValidationError::MisalignedMsrpm);
    g_vmcb.control.msrpm_base_pa = 0x00104000ULL;

    // Invalid n_cr3 rejected when NP_ENABLE bit 0 is set.
    g_vmcb.control.n_cr3 = 0x00200001ULL;
    EXPECT_EQ(VmcbValidateControl(g_vmcb.control, 64u), VmcbValidationError::InvalidNestedCr3);
    g_vmcb.control.n_cr3 = MakeNptCr3(0x00200000ULL);

    // State validation: EFER.SVME clear, PG without PE, LMA/LME mismatch, non-canonical RIP.
    g_vmcb.save.efer &= ~kEferSvme;
    EXPECT_EQ(VmcbValidateState(g_vmcb.save), VmcbValidationError::EferSvmeClear);
    g_vmcb.save.efer |= kEferSvme;

    g_vmcb.save.cr0 = kCr0Pg;
    EXPECT_EQ(VmcbValidateState(g_vmcb.save), VmcbValidationError::Cr0PgWithoutPe);
    g_vmcb.save.cr0 = kCr0Pe | kCr0Pg;

    g_vmcb.save.efer &= ~kEferLma;
    EXPECT_EQ(VmcbValidateState(g_vmcb.save), VmcbValidationError::EferLmaLmeMismatch);
    g_vmcb.save.efer |= kEferLma;

    g_vmcb.save.rip = 0x0000800000001234ULL;
    EXPECT_EQ(VmcbValidateState(g_vmcb.save), VmcbValidationError::NonCanonicalRip);

    // #VMEXIT decoding.
    EXPECT_EQ(DecodeSvmExit(kSvmExitCpuid, 0ULL, 0ULL).kind, SvmExitKind::Cpuid);
    EXPECT_EQ(DecodeSvmExit(kSvmExitHlt, 0ULL, 0ULL).kind, SvmExitKind::Hlt);
    EXPECT_EQ(DecodeSvmExit(kSvmExitVmmcall, 0ULL, 0ULL).kind, SvmExitKind::Vmmcall);
    EXPECT_EQ(DecodeSvmExit(kSvmExitInvalid, 0ULL, 0ULL).kind, SvmExitKind::Invalid);
    EXPECT_EQ(DecodeSvmExit(kSvmExitMsr, 0ULL, 0ULL).kind, SvmExitKind::Rdmsr);
    EXPECT_EQ(DecodeSvmExit(kSvmExitMsr, 1ULL, 0ULL).kind, SvmExitKind::Wrmsr);

    const SvmDecodedExit cr3_w = DecodeSvmExit(kSvmExitCr0Write + 3ULL, 0ULL, 0ULL);
    EXPECT_EQ(cr3_w.kind, SvmExitKind::CrWrite);
    EXPECT_EQ(cr3_w.cr_number, 3u);

    const SvmDecodedExit pf_excp = DecodeSvmExit(kSvmExitExcpBase + 14ULL, 0ULL, 0ULL);
    EXPECT_EQ(pf_excp.kind, SvmExitKind::Exception);
    EXPECT_EQ(pf_excp.exception_vector, 14u);

    // SVM IOIO: 2-byte REP OUTSW to port 0x1F0, next_rip = 0x401002.
    const u64 svm_io1 = (0x01F0ULL << 16u) | (1ULL << 5) | (1ULL << 3) | (1ULL << 2);
    const SvmDecodedExit svm_io = DecodeSvmExit(kSvmExitIoio, svm_io1, 0x401002ULL);
    EXPECT_EQ(svm_io.kind, SvmExitKind::Ioio);
    EXPECT_EQ(svm_io.io.port, 0x01F0u);
    EXPECT_EQ(svm_io.io.access_bytes, 2u);
    EXPECT_FALSE(svm_io.io.is_in);
    EXPECT_TRUE(svm_io.io.is_string);
    EXPECT_TRUE(svm_io.io.is_rep);
    EXPECT_EQ(svm_io.io.next_rip, 0x401002ULL);

    // SVM NPF: exec fault on present user GPA 0x900000 during final translation.
    const u64 npf_info1 = kNptFaultPresent | kNptFaultUser | kNptFaultExec | kNptFaultFinal;
    const SvmDecodedExit npf = DecodeSvmExit(kSvmExitNpf, npf_info1, 0x900000ULL);
    EXPECT_EQ(npf.kind, SvmExitKind::NestedPageFault);
    EXPECT_EQ(npf.npf.fault_gpa, 0x900000ULL);
    EXPECT_TRUE(npf.npf.present);
    EXPECT_FALSE(npf.npf.write);
    EXPECT_TRUE(npf.npf.user);
    EXPECT_TRUE(npf.npf.exec);
    EXPECT_TRUE(npf.npf.final_gpa);
    EXPECT_FALSE(npf.npf.guest_page_table);
}

// ===========================================================================
// 5. 4-Level EPT & NPT Mapper
// ===========================================================================

void TestEptAndNptPointers()
{
    // Valid WB EPTP with A/D enabled: MT=6, walk-len=3 (bits 5:3 = 0x18), A/D=bit 6 (0x40).
    const u64 eptp = MakeEptPointer(0x00100000ULL, EptMemType::WriteBack, true);
    EXPECT_EQ(eptp, 0x00100000ULL | (3ULL << 3) | (1ULL << 6) | 6ULL);
    EXPECT_TRUE(ValidateEptPointer(eptp));

    // Valid UC EPTP without A/D.
    const u64 eptp_uc = MakeEptPointer(0x00200000ULL, EptMemType::Uncacheable, false);
    EXPECT_EQ(eptp_uc, 0x00200000ULL | (3ULL << 3) | 0ULL);
    EXPECT_TRUE(ValidateEptPointer(eptp_uc));

    // Invalid EPTP arguments rejected.
    EXPECT_EQ(MakeEptPointer(0ULL, EptMemType::WriteBack, true), 0ULL);
    EXPECT_EQ(MakeEptPointer(0x00100100ULL, EptMemType::WriteBack, true), 0ULL);
    EXPECT_EQ(MakeEptPointer(0x00100000ULL, EptMemType::WriteCombining, true), 0ULL);
    EXPECT_FALSE(ValidateEptPointer(0x00100000ULL | (2ULL << 3) | 6ULL)); // wrong walk length
    EXPECT_FALSE(ValidateEptPointer(eptp | (1ULL << 8)));                 // reserved bit 8 set

    // AMD nCR3 builder/validator.
    const u64 ncr3 = MakeNptCr3(0x00300000ULL, true, false);
    EXPECT_EQ(ncr3, 0x00300000ULL | kNptCr3Pwt);
    EXPECT_TRUE(ValidateNptCr3(ncr3));
    EXPECT_EQ(MakeNptCr3(0ULL), 0ULL);
    EXPECT_EQ(MakeNptCr3(0x00300040ULL), 0ULL);
    EXPECT_FALSE(ValidateNptCr3(ncr3 | 1ULL));
}

void TestIntelEpt4LevelMapper()
{
    g_pool.Reset(0x00800000ULL);
    EptNptMapper mapper{};
    EXPECT_EQ(mapper.Init(&g_pool, GuestPagingMode::IntelEpt, /*enable_ad=*/true, /*enforce_wx=*/true), EptStatus::Ok);
    EXPECT_TRUE(mapper.IsInitialized());
    EXPECT_EQ(g_pool.UsedCount(), 1u); // root PML4 only
    EXPECT_TRUE(ValidateEptPointer(mapper.EptPointer()));
    EXPECT_EQ(mapper.NptCr3(), 0ULL);

    // W^X rejection, write-without-read rejection, reserved memtype rejection.
    EXPECT_EQ(mapper.MapPage4K(0x1000ULL, 0x10000000ULL, kEptPermRwx), EptStatus::WxViolation);
    EXPECT_EQ(mapper.MapPage4K(0x1000ULL, 0x10000000ULL, kEptPermWrite), EptStatus::InvalidPerms);
    EXPECT_EQ(mapper.MapPage4K(0x1000ULL, 0x10000000ULL, kEptPermRead, static_cast<EptMemType>(2u)),
              EptStatus::InvalidMemType);
    EXPECT_EQ(mapper.MapPage4K(0x1001ULL, 0x10000000ULL, kEptPermRw), EptStatus::Misaligned);

    // Map 4 KiB RW data page + verify translation, offset preservation, and A/D tracking.
    const u64 epoch_before = mapper.InvalidationEpoch();
    EXPECT_EQ(mapper.MapPage4K(0x0000000000005000ULL, 0x0000000020005000ULL, kEptPermRw, EptMemType::WriteBack),
              EptStatus::Ok);
    EXPECT_EQ(mapper.Mapped4KCount(), 1u);
    EXPECT_EQ(g_pool.UsedCount(), 4u); // PML4 + PDPT + PD + PT
    EXPECT_NE(mapper.InvalidationEpoch(), epoch_before);

    bool acc = true;
    bool dirty = true;
    bool is_large = true;
    EXPECT_EQ(mapper.QueryLeafAdBits(0x5000ULL, &acc, &dirty, &is_large), EptStatus::Ok);
    EXPECT_FALSE(acc);
    EXPECT_FALSE(dirty);
    EXPECT_FALSE(is_large);

    u64 hpa = 0ULL;
    u64 fault = 0ULL;
    EXPECT_EQ(mapper.TranslateGpa(0x5789ULL, kEptPermRead, &hpa, &fault), EptStatus::Ok);
    EXPECT_EQ(hpa, 0x20005789ULL);
    EXPECT_EQ(fault, 0ULL);
    EXPECT_EQ(mapper.QueryLeafAdBits(0x5000ULL, &acc, &dirty), EptStatus::Ok);
    EXPECT_TRUE(acc);
    EXPECT_FALSE(dirty);

    // Exec on RW page must fail with EPT fault bits showing Exec access on R|W entry.
    EXPECT_EQ(mapper.TranslateGpa(0x5000ULL, kEptPermExec, &hpa, &fault), EptStatus::PermissionDenied);
    EXPECT_EQ(hpa, 0ULL);
    EXPECT_EQ(fault & kEptFaultExec, kEptFaultExec);
    EXPECT_EQ(fault & (kEptFaultEntryRead | kEptFaultEntryWrite | kEptFaultEntryExec),
              kEptFaultEntryRead | kEptFaultEntryWrite);
    EXPECT_EQ(mapper.QueryLeafAdBits(0x5000ULL, &acc, &dirty), EptStatus::Ok);
    EXPECT_FALSE(dirty); // denied access must not set Dirty

    // Permitted write sets Dirty.
    EXPECT_EQ(mapper.TranslateGpa(0x5010ULL, kEptPermWrite, &hpa, &fault), EptStatus::Ok);
    EXPECT_EQ(hpa, 0x20005010ULL);
    EXPECT_EQ(mapper.QueryLeafAdBits(0x5000ULL, &acc, &dirty), EptStatus::Ok);
    EXPECT_TRUE(acc);
    EXPECT_TRUE(dirty);

    // Unmap 4 KiB page reclaims PT, PD, and PDPT cleanly back to the pool.
    EXPECT_EQ(mapper.UnmapPage4K(0x5000ULL), EptStatus::Ok);
    EXPECT_EQ(mapper.Mapped4KCount(), 0u);
    EXPECT_EQ(g_pool.UsedCount(), 1u); // only root PML4 remains
    EXPECT_EQ(mapper.TranslateGpa(0x5000ULL, kEptPermRead, &hpa, &fault), EptStatus::NotPresent);
    EXPECT_EQ(fault & kEptFaultRead, kEptFaultRead);
    EXPECT_EQ(fault & (kEptFaultEntryRead | kEptFaultEntryWrite | kEptFaultEntryExec), 0ULL);

    // 2 MiB large page: reject misaligned GPA/HPA, map aligned, translate, then split.
    EXPECT_EQ(mapper.MapPage2M(0x00201000ULL, 0x40000000ULL, kEptPermRx), EptStatus::Misaligned);
    EXPECT_EQ(mapper.MapPage2M(0x00200000ULL, 0x40001000ULL, kEptPermRx), EptStatus::Misaligned);
    EXPECT_EQ(mapper.MapPage2M(0x00200000ULL, 0x40000000ULL, kEptPermRx, EptMemType::WriteBack), EptStatus::Ok);
    EXPECT_EQ(mapper.Mapped2MCount(), 1u);
    EXPECT_EQ(g_pool.UsedCount(), 3u); // PML4 + PDPT + PD

    EXPECT_EQ(mapper.TranslateGpa(0x003ABCDEULL, kEptPermExec, &hpa, &fault), EptStatus::Ok);
    EXPECT_EQ(hpa, 0x401ABCDEULL);
    EXPECT_EQ(mapper.QueryLeafAdBits(0x00200000ULL, &acc, &dirty, &is_large), EptStatus::Ok);
    EXPECT_TRUE(acc);
    EXPECT_FALSE(dirty);
    EXPECT_TRUE(is_large);

    // Splitting 2 MiB page by remapping one 4 KiB page inside it with RW perms.
    EXPECT_EQ(mapper.MapPage4K(0x00202000ULL, 0x55550000ULL, kEptPermRw, EptMemType::Uncacheable), EptStatus::Ok);
    EXPECT_EQ(mapper.Mapped2MCount(), 0u);
    EXPECT_EQ(mapper.Mapped4KCount(), 512u);
    EXPECT_EQ(g_pool.UsedCount(), 4u); // +1 PT from split

    // Remapped 4 KiB page points to new HPA and is RW (non-exec).
    EXPECT_EQ(mapper.TranslateGpa(0x00202456ULL, kEptPermWrite, &hpa, &fault), EptStatus::Ok);
    EXPECT_EQ(hpa, 0x55550456ULL);
    EXPECT_EQ(mapper.TranslateGpa(0x00202456ULL, kEptPermExec, &hpa, &fault), EptStatus::PermissionDenied);

    // Sibling 4 KiB pages preserved original HPA, RX permissions, and Accessed bit.
    EXPECT_EQ(mapper.TranslateGpa(0x00201020ULL, kEptPermExec, &hpa, &fault), EptStatus::Ok);
    EXPECT_EQ(hpa, 0x40001020ULL);
    EXPECT_EQ(mapper.QueryLeafAdBits(0x00201000ULL, &acc, &dirty, &is_large), EptStatus::Ok);
    EXPECT_TRUE(acc);
    EXPECT_FALSE(is_large);

    // Opting out of W^X permits RWX mapping when explicitly disabled.
    mapper.SetEnforceWx(false);
    EXPECT_EQ(mapper.MapPage4K(0x0000008000000000ULL, 0x60000000ULL, kEptPermRwx), EptStatus::Ok);
    EXPECT_EQ(mapper.TranslateGpa(0x0000008000000088ULL, kEptPermRwx, &hpa, &fault), EptStatus::Ok);
    EXPECT_EQ(hpa, 0x60000088ULL);

    mapper.Reset();
    EXPECT_EQ(g_pool.UsedCount(), 0u);
}

void TestAmdNpt4LevelMapperAndPoolOom()
{
    g_pool.Reset(0x00900000ULL);
    EptNptMapper npt{};
    EXPECT_EQ(npt.Init(&g_pool, GuestPagingMode::AmdNpt, /*enable_ad=*/true, /*enforce_wx=*/true), EptStatus::Ok);
    EXPECT_TRUE(ValidateNptCr3(npt.NptCr3()));
    EXPECT_EQ(npt.EptPointer(), 0ULL);

    // AMD NPT forbids execute-only without read, and enforces W^X.
    EXPECT_EQ(npt.MapPage4K(0x1000ULL, 0x1000000ULL, kEptPermExec), EptStatus::InvalidPerms);
    EXPECT_EQ(npt.MapPage4K(0x1000ULL, 0x1000000ULL, kEptPermRwx), EptStatus::WxViolation);

    // Map 2 MiB RX code region + 4 KiB RW data region.
    EXPECT_EQ(npt.MapPage2M(0x00400000ULL, 0x10000000ULL, kEptPermRx, EptMemType::WriteBack), EptStatus::Ok);
    EXPECT_EQ(npt.MapPage4K(0x00001000ULL, 0x12000000ULL, kEptPermRw, EptMemType::Uncacheable), EptStatus::Ok);

    u64 hpa = 0ULL;
    u64 fault = 0ULL;
    EXPECT_EQ(npt.TranslateGpa(0x00401234ULL, kEptPermExec, &hpa, &fault), EptStatus::Ok);
    EXPECT_EQ(hpa, 0x10001234ULL);

    // Write to RX page produces AMD NPF error code: Present | Write | User | Final.
    EXPECT_EQ(npt.TranslateGpa(0x00401234ULL, kEptPermWrite, &hpa, &fault), EptStatus::PermissionDenied);
    EXPECT_EQ(fault, kNptFaultPresent | kNptFaultWrite | kNptFaultUser | kNptFaultFinal);

    // Exec on RW page produces AMD NPF error code: Present | User | Exec | Final.
    EXPECT_EQ(npt.TranslateGpa(0x00001000ULL, kEptPermExec, &hpa, &fault), EptStatus::PermissionDenied);
    EXPECT_EQ(fault, kNptFaultPresent | kNptFaultUser | kNptFaultExec | kNptFaultFinal);

    // Write on RW page updates A and D bits.
    EXPECT_EQ(npt.TranslateGpa(0x00001040ULL, kEptPermWrite, &hpa, &fault), EptStatus::Ok);
    EXPECT_EQ(hpa, 0x12000040ULL);
    bool acc = false;
    bool dirty = false;
    EXPECT_EQ(npt.QueryLeafAdBits(0x00001000ULL, &acc, &dirty), EptStatus::Ok);
    EXPECT_TRUE(acc);
    EXPECT_TRUE(dirty);

    // Unmap 2 MiB page cleanly.
    EXPECT_EQ(npt.UnmapPage2M(0x00400000ULL), EptStatus::Ok);
    EXPECT_EQ(npt.Mapped2MCount(), 0u);
    EXPECT_EQ(npt.TranslateGpa(0x00400000ULL, kEptPermRead, &hpa, &fault), EptStatus::NotPresent);
    EXPECT_EQ(fault, kNptFaultUser | kNptFaultFinal);

    // Exhaust the pool down to 2 free pages, then attempt a brand-new 4-level GPA
    // needing 3 intermediate tables (PDPT+PD+PT): must return OutOfMemory and unwind cleanly!
    u32 held[kEptMaxPoolPages] = {};
    u32 held_count = 0u;
    while (g_pool.FreeCount() > 2u)
    {
        u32 idx = 0u;
        EXPECT_TRUE(g_pool.AllocTable(&idx));
        held[held_count++] = idx;
    }
    const u32 used_before_oom = g_pool.UsedCount();
    EXPECT_EQ(npt.MapPage4K(0x0000010000000000ULL, 0x30000000ULL, kEptPermRw), EptStatus::OutOfMemory);
    EXPECT_EQ(g_pool.UsedCount(), used_before_oom); // zero leaked intermediate tables!

    for (u32 i = 0u; i < held_count; ++i)
    {
        EXPECT_TRUE(g_pool.FreeTable(held[i]));
    }
    npt.Reset();
    EXPECT_EQ(g_pool.UsedCount(), 0u);
}

// ===========================================================================
// 6. Boot Self-Test `HypervisorSelfTest()`
// ===========================================================================

void TestBootSelfTest()
{
    g_crypto_serial.clear();
    HypervisorSelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[hypervisor-selftest] PASS (vmx-controls-vmcs)") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[hypervisor-selftest] PASS (vmx-svm-exit-decode)") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[hypervisor-selftest] PASS (svm-vmcb-contract)") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[hypervisor-selftest] PASS (ept-npt-4level)") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[hypervisor-selftest] PASS (all)") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
}

} // namespace

int main()
{
    TestVmxControlAdjustment();
    TestVmcsEncodingsAndValidation();
    TestVmxExitDecoder();
    TestSvmVmcbAndExitDecoder();
    TestEptAndNptPointers();
    TestIntelEpt4LevelMapper();
    TestAmdNpt4LevelMapperAndPoolOom();
    TestBootSelfTest();
    return duetos_host_test::finish_main("test_hypervisor_vmx_svm_wave20");
}
