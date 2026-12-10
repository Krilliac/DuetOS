#include "virt/vmx_svm.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "virt/ept_npt.h"

namespace duetos::virt
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define DUETOS_HV_NOINLINE __declspec(noinline)
#else
#define DUETOS_HV_NOINLINE __attribute__((noinline))
#endif

inline u64 PhysAddrUpperMask(u8 max_phys_addr_bits)
{
    if (max_phys_addr_bits >= 64u)
    {
        return 0ULL;
    }
    return ~((1ULL << max_phys_addr_bits) - 1ULL);
}

void EmitPass(const char* label)
{
    arch::SerialWrite("[hypervisor-selftest] PASS (");
    arch::SerialWrite(label);
    arch::SerialWrite(")\n");
}

void EmitFail(const char* label)
{
    arch::SerialWrite("[hypervisor-selftest] FAIL (");
    arch::SerialWrite(label);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x200Cu);
}

void ZeroBytes(void* ptr, usize len)
{
    auto* bytes = static_cast<u8*>(ptr);
    for (usize i = 0u; i < len; ++i)
    {
        bytes[i] = 0u;
    }
}

// BSS backing storage for boot self-test so stack frames stay well below 2 KiB.
EptPagePool g_selftest_pool{};
Vmcb g_selftest_vmcb{};

DUETOS_HV_NOINLINE bool TestVmxControlsAndVmcs()
{
    // IA32_VMX_TRUE_PROCBASED_CTLS style capability:
    //   allowed0 (must-be-1) = 0x0401E172
    //   allowed1 (can-be-1)  = 0xFFF9FFFE
    const u64 cap_msr = (0xFFF9FFFEULL << 32u) | 0x0401E172ULL;
    u32 ctls = 0u;
    const u32 req1 = kVmxProcHltExiting | kVmxProcActivateSecondary;
    const u32 req0 = kVmxProcUncondIoExiting;
    if (!AdjustVmxControls(req1, req0, cap_msr, &ctls))
    {
        return false;
    }
    if ((ctls & req1) != req1 || (ctls & req0) != 0u || (ctls & 0x0401E172u) != 0x0401E172u)
    {
        return false;
    }
    // Requesting a disallowed 1-bit (bit 0) must fail.
    if (AdjustVmxControls(1u << 0, 0u, cap_msr, &ctls))
    {
        return false;
    }
    // Requesting 0 on a mandatory 1-bit (bit 1) must fail.
    if (AdjustVmxControls(0u, 1u << 1, cap_msr, &ctls))
    {
        return false;
    }

    // Valid 64-bit IA-32e VMCS shadow state with EPT + VPID enabled.
    VmcsShadowState vmcs{};
    vmcs.cpu_based_ctls = kVmxProcActivateSecondary | kVmxProcHltExiting;
    vmcs.secondary_cpu_based_ctls = kVmxSecProcEnableEpt | kVmxSecProcEnableVpid;
    vmcs.vm_entry_ctls = kVmxEntryIa32eGuest | kVmxEntryLoadIa32Efer;
    vmcs.vpid = 1u;
    vmcs.ept_pointer = MakeEptPointer(0x00200000ULL, EptMemType::WriteBack, true);
    vmcs.guest_cr0 = kCr0Pe | kCr0Ne | kCr0Pg;
    vmcs.guest_cr3 = 0x00100000ULL;
    vmcs.guest_cr4 = kCr4Pae | kCr4Vmxe;
    vmcs.guest_efer = kEferLme | kEferLma | kEferNxe;
    vmcs.guest_rip = 0xFFFFFFFF80100000ULL;
    vmcs.guest_rsp = 0xFFFFFFFF80200000ULL;
    vmcs.guest_gdtr_base = 0xFFFFFFFF80300000ULL;
    vmcs.guest_idtr_base = 0xFFFFFFFF80301000ULL;
    vmcs.guest_cs_access_rights = kSegArLongModeBit;

    if (ValidateVmcsEntry(vmcs) != VmcsValidationError::Ok)
    {
        return false;
    }

    // Zero VPID while VPID enabled must fail.
    vmcs.vpid = 0u;
    if (ValidateVmcsEntry(vmcs) != VmcsValidationError::ZeroVpidWhenEnabled)
    {
        return false;
    }
    vmcs.vpid = 1u;

    // Non-canonical RIP must fail.
    vmcs.guest_rip = 0x0001800000000000ULL;
    if (ValidateVmcsEntry(vmcs) != VmcsValidationError::NonCanonicalRip)
    {
        return false;
    }
    return true;
}

DUETOS_HV_NOINLINE bool TestVmxAndSvmExitDecode()
{
    // Intel VMX IOIO exit: 1-byte IN from COM1 (0x3F8), immediate encoding.
    const u64 io_qual = (0x3F8ULL << 16u) | (1ULL << 6) | (1ULL << 3) | 0ULL;
    const VmxDecodedExit vmx_io = DecodeVmxExit(kVmxExitIoInstruction, io_qual, 0ULL, 2u);
    if (vmx_io.kind != VmxExitKind::IoInstruction || vmx_io.io.port != 0x3F8u || vmx_io.io.access_bytes != 1u ||
        !vmx_io.io.is_in || !vmx_io.io.is_imm || vmx_io.io.is_rep)
    {
        return false;
    }

    // Intel VMX EPT violation: write on read-only present page.
    const u64 ept_qual = kEptFaultWrite | kEptFaultEntryRead | kEptFaultGlaValid | kEptFaultGpaTranslation;
    const VmxDecodedExit vmx_ept = DecodeVmxExit(kVmxExitEptViolation, ept_qual, 0x400000ULL, 0u);
    if (vmx_ept.kind != VmxExitKind::EptViolation || !vmx_ept.ept.write || !vmx_ept.ept.present ||
        !vmx_ept.ept.ept_readable || vmx_ept.ept.ept_writable || vmx_ept.ept.guest_phys_addr != 0x400000ULL)
    {
        return false;
    }

    // AMD-V #VMEXIT(NPF): user-mode write fault on present GPA 0x800000.
    const u64 npf_info1 = kNptFaultPresent | kNptFaultWrite | kNptFaultUser | kNptFaultFinal;
    const SvmDecodedExit svm_npf = DecodeSvmExit(kSvmExitNpf, npf_info1, 0x800000ULL);
    if (svm_npf.kind != SvmExitKind::NestedPageFault || !svm_npf.npf.present || !svm_npf.npf.write ||
        !svm_npf.npf.user || !svm_npf.npf.final_gpa || svm_npf.npf.fault_gpa != 0x800000ULL)
    {
        return false;
    }

    // AMD-V #VMEXIT(IOIO): 4-byte OUT to 0xCF8.
    const u64 svm_io1 = (0xCF8ULL << 16u) | (1ULL << 6);
    const SvmDecodedExit svm_io = DecodeSvmExit(kSvmExitIoio, svm_io1, 0x1004ULL);
    if (svm_io.kind != SvmExitKind::Ioio || svm_io.io.port != 0xCF8u || svm_io.io.access_bytes != 4u ||
        svm_io.io.is_in || svm_io.io.next_rip != 0x1004ULL)
    {
        return false;
    }
    return true;
}

DUETOS_HV_NOINLINE bool TestSvmVmcbValidation()
{
    ZeroBytes(&g_selftest_vmcb, sizeof(g_selftest_vmcb));
    g_selftest_vmcb.control.guest_asid = 1u;
    g_selftest_vmcb.control.intercept_misc1 = kSvmInterceptCpuid | kSvmInterceptHlt;
    g_selftest_vmcb.control.intercept_misc2 = kSvmInterceptVmrun | kSvmInterceptVmmcall;
    g_selftest_vmcb.control.np_enable = kSvmNpEnableBit;
    g_selftest_vmcb.control.n_cr3 = MakeNptCr3(0x00400000ULL);

    g_selftest_vmcb.save.efer = kEferSvme | kEferLme | kEferLma;
    g_selftest_vmcb.save.cr0 = kCr0Pe | kCr0Pg;
    g_selftest_vmcb.save.cr4 = kCr4Pae;
    g_selftest_vmcb.save.rip = 0x0000000000100000ULL;
    g_selftest_vmcb.save.rsp = 0x0000000000200000ULL;
    g_selftest_vmcb.save.gdtr.base = 0x0000000000300000ULL;
    g_selftest_vmcb.save.idtr.base = 0x0000000000301000ULL;

    if (VmcbValidate(g_selftest_vmcb, 64u) != VmcbValidationError::Ok)
    {
        return false;
    }

    // Zero ASID must be rejected.
    g_selftest_vmcb.control.guest_asid = 0u;
    if (VmcbValidateControl(g_selftest_vmcb.control, 64u) != VmcbValidationError::ZeroAsid)
    {
        return false;
    }
    g_selftest_vmcb.control.guest_asid = 1u;

    // Missing VMRUN intercept must be rejected.
    g_selftest_vmcb.control.intercept_misc2 = 0u;
    if (VmcbValidateControl(g_selftest_vmcb.control, 64u) != VmcbValidationError::VmrunNotIntercepted)
    {
        return false;
    }
    return true;
}

DUETOS_HV_NOINLINE bool TestEptAndNptMapper()
{
    g_selftest_pool.Reset(0x00500000ULL);
    EptNptMapper ept{};
    if (ept.Init(&g_selftest_pool, GuestPagingMode::IntelEpt, true, true) != EptStatus::Ok)
    {
        return false;
    }
    if (!ValidateEptPointer(ept.EptPointer()))
    {
        return false;
    }

    // W^X must reject RWX when enforced.
    if (ept.MapPage4K(0x1000ULL, 0x2000000ULL, kEptPermRwx) != EptStatus::WxViolation)
    {
        return false;
    }

    // Map 4 KiB RW page + translate read/write + verify A/D bits + deny exec.
    if (ept.MapPage4K(0x1000ULL, 0x2000000ULL, kEptPermRw, EptMemType::WriteBack) != EptStatus::Ok)
    {
        return false;
    }
    u64 hpa = 0ULL;
    u64 fault = 0ULL;
    if (ept.TranslateGpa(0x1234ULL, kEptPermRead, &hpa, &fault) != EptStatus::Ok || hpa != 0x2000234ULL)
    {
        return false;
    }
    bool acc = false;
    bool dirty = false;
    if (ept.QueryLeafAdBits(0x1000ULL, &acc, &dirty) != EptStatus::Ok || !acc || dirty)
    {
        return false;
    }
    if (ept.TranslateGpa(0x1234ULL, kEptPermWrite, &hpa, &fault) != EptStatus::Ok || hpa != 0x2000234ULL)
    {
        return false;
    }
    if (ept.QueryLeafAdBits(0x1000ULL, &acc, &dirty) != EptStatus::Ok || !acc || !dirty)
    {
        return false;
    }
    if (ept.TranslateGpa(0x1000ULL, kEptPermExec, &hpa, &fault) != EptStatus::PermissionDenied ||
        (fault & kEptFaultExec) == 0ULL || (fault & kEptFaultEntryRead) == 0ULL)
    {
        return false;
    }

    // Misaligned 2 MiB map rejected; aligned 2 MiB map + split via 4 KiB unmap succeeds.
    if (ept.MapPage2M(0x201000ULL, 0x4000000ULL, kEptPermRx) != EptStatus::Misaligned)
    {
        return false;
    }
    if (ept.MapPage2M(0x400000ULL, 0x4000000ULL, kEptPermRx) != EptStatus::Ok)
    {
        return false;
    }
    if (ept.TranslateGpa(0x405678ULL, kEptPermExec, &hpa, &fault) != EptStatus::Ok || hpa != 0x4005678ULL)
    {
        return false;
    }
    if (ept.UnmapPage4K(0x400000ULL) != EptStatus::Ok)
    {
        return false;
    }
    if (ept.TranslateGpa(0x400000ULL, kEptPermRead, &hpa, &fault) != EptStatus::NotPresent)
    {
        return false;
    }
    if (ept.TranslateGpa(0x401000ULL, kEptPermExec, &hpa, &fault) != EptStatus::Ok || hpa != 0x4001000ULL)
    {
        return false;
    }

    ept.Reset();
    if (g_selftest_pool.UsedCount() != 0u)
    {
        return false;
    }

    // AMD NPT smoke check.
    EptNptMapper npt{};
    if (npt.Init(&g_selftest_pool, GuestPagingMode::AmdNpt, true, true) != EptStatus::Ok)
    {
        return false;
    }
    if (!ValidateNptCr3(npt.NptCr3()))
    {
        return false;
    }
    if (npt.MapPage4K(0x2000ULL, 0x8000000ULL, kEptPermRead) != EptStatus::Ok)
    {
        return false;
    }
    if (npt.TranslateGpa(0x2ABCULL, kEptPermRead, &hpa, &fault) != EptStatus::Ok || hpa != 0x8000ABCULL)
    {
        return false;
    }
    if (npt.TranslateGpa(0x2ABCULL, kEptPermWrite, &hpa, &fault) != EptStatus::PermissionDenied ||
        (fault & (kNptFaultPresent | kNptFaultWrite | kNptFaultUser | kNptFaultFinal)) !=
            (kNptFaultPresent | kNptFaultWrite | kNptFaultUser | kNptFaultFinal))
    {
        return false;
    }
    npt.Reset();
    return g_selftest_pool.UsedCount() == 0u;
}

} // namespace

// ---------------------------------------------------------------------------
// 1. VMX Control MSR Adjustment
// ---------------------------------------------------------------------------

bool AdjustVmxControls(u32 requested_1, u32 requested_0, u64 cap_msr, u32* out_ctls)
{
    if (out_ctls == nullptr)
    {
        return false;
    }

    const u32 allowed0 = static_cast<u32>(cap_msr & 0xFFFFFFFFULL); // 1 => bit MUST be 1
    const u32 allowed1 = static_cast<u32>(cap_msr >> 32u);          // 1 => bit ALLOWED to be 1

    // Reject impossible capability MSR where a bit must be 1 yet cannot be 1.
    if ((allowed0 & ~allowed1) != 0u)
    {
        return false;
    }
    // Reject contradictory caller request (same bit requested as both 1 and 0).
    if ((requested_1 & requested_0) != 0u)
    {
        return false;
    }
    // Reject requested 1-bit that hardware forbids from being 1.
    if ((requested_1 & ~allowed1) != 0u)
    {
        return false;
    }
    // Reject requested 0-bit that hardware requires to be 1.
    if ((requested_0 & allowed0) != 0u)
    {
        return false;
    }

    *out_ctls = (requested_1 | allowed0) & allowed1;
    return true;
}

// ---------------------------------------------------------------------------
// 2. Canonical Address & VMCS Shadow-State Entry Validator
// ---------------------------------------------------------------------------

bool IsCanonicalAddress(u64 addr)
{
    const u64 top = addr >> 47u;
    return top == 0ULL || top == 0x1FFFFULL;
}

VmcsValidationError ValidateVmcsEntry(const VmcsShadowState& state, const VmxFixedCaps& caps)
{
    const bool secondary_active = (state.cpu_based_ctls & kVmxProcActivateSecondary) != 0u;
    const bool unrestricted_guest =
        secondary_active && ((state.secondary_cpu_based_ctls & kVmxSecProcUnrestrictedGuest) != 0u);

    // 1. CR0 fixed0 / fixed1 & PG-requires-PE invariants (Intel SDM §26.3.1.1).
    u64 eff_cr0_fixed0 = caps.cr0_fixed0;
    if (unrestricted_guest)
    {
        eff_cr0_fixed0 &= ~(kCr0Pe | kCr0Pg);
    }
    if ((state.guest_cr0 & eff_cr0_fixed0) != eff_cr0_fixed0)
    {
        return VmcsValidationError::Cr0Fixed0Violation;
    }
    if ((state.guest_cr0 & ~caps.cr0_fixed1) != 0ULL)
    {
        return VmcsValidationError::Cr0Fixed1Violation;
    }
    if ((state.guest_cr0 & kCr0Pg) != 0ULL && (state.guest_cr0 & kCr0Pe) == 0ULL)
    {
        return VmcsValidationError::Cr0PgWithoutPe;
    }

    // 2. CR4 fixed0 / fixed1 invariants.
    if ((state.guest_cr4 & caps.cr4_fixed0) != caps.cr4_fixed0)
    {
        return VmcsValidationError::Cr4Fixed0Violation;
    }
    if ((state.guest_cr4 & ~caps.cr4_fixed1) != 0ULL)
    {
        return VmcsValidationError::Cr4Fixed1Violation;
    }

    // 3. IA-32e mode & IA32_EFER LMA/LME consistency (Intel SDM §26.3.1.1, §26.3.1.5).
    const bool ia32e_guest = (state.vm_entry_ctls & kVmxEntryIa32eGuest) != 0u;
    const bool pg = (state.guest_cr0 & kCr0Pg) != 0ULL;
    const bool pae = (state.guest_cr4 & kCr4Pae) != 0ULL;
    const bool lme = (state.guest_efer & kEferLme) != 0ULL;
    const bool lma = (state.guest_efer & kEferLma) != 0ULL;

    if (ia32e_guest)
    {
        if (!pg || !pae)
        {
            return VmcsValidationError::Ia32eRequiresPgAndPae;
        }
        if (!lma || !lme)
        {
            return VmcsValidationError::EferLmaLmeMismatch;
        }
        if ((state.guest_cs_access_rights & kSegArLongModeBit) != 0u &&
            (state.guest_cs_access_rights & kSegArDefaultOpBit) != 0u)
        {
            return VmcsValidationError::CsLongAndDefaultBothSet;
        }
    }
    else
    {
        if (lma)
        {
            return VmcsValidationError::EferLmaLmeMismatch;
        }
        if (pg && lme)
        {
            return VmcsValidationError::EferLmaLmeMismatch;
        }
    }

    // 4. Canonical RIP / RSP / GDTR.base / IDTR.base checks.
    if (!IsCanonicalAddress(state.guest_rip) || (!ia32e_guest && (state.guest_rip >> 32u) != 0ULL))
    {
        return VmcsValidationError::NonCanonicalRip;
    }
    if (!IsCanonicalAddress(state.guest_rsp))
    {
        return VmcsValidationError::NonCanonicalRsp;
    }
    if (!IsCanonicalAddress(state.guest_gdtr_base))
    {
        return VmcsValidationError::NonCanonicalGdtrBase;
    }
    if (!IsCanonicalAddress(state.guest_idtr_base))
    {
        return VmcsValidationError::NonCanonicalIdtrBase;
    }

    // 5. VPID must be non-zero whenever VPID is enabled (Intel SDM §26.2.1.1).
    const bool vpid_enabled = secondary_active && ((state.secondary_cpu_based_ctls & kVmxSecProcEnableVpid) != 0u);
    if (vpid_enabled && state.vpid == 0u)
    {
        return VmcsValidationError::ZeroVpidWhenEnabled;
    }

    // 6. EPTP validation whenever EPT is enabled.
    const bool ept_enabled = secondary_active && ((state.secondary_cpu_based_ctls & kVmxSecProcEnableEpt) != 0u);
    if (ept_enabled && !ValidateEptPointer(state.ept_pointer, caps.max_phys_addr_bits))
    {
        return VmcsValidationError::InvalidEptPointer;
    }

    // 7. CR3 physical address width.
    if ((state.guest_cr3 & PhysAddrUpperMask(caps.max_phys_addr_bits)) != 0ULL)
    {
        return VmcsValidationError::Cr3ExceedsPhysWidth;
    }

    // 8. RFLAGS reserved bits (bit 1 must be 1; reserved bits must be 0).
    if ((state.guest_rflags & kRflagsFixed1) == 0ULL || (state.guest_rflags & kRflagsReservedZeroMask) != 0ULL)
    {
        return VmcsValidationError::InvalidRflags;
    }

    // 9. VMCS link pointer must be ~0ULL or a valid 4 KiB-aligned physical address.
    if (state.vmcs_link_pointer != 0xFFFFFFFFFFFFFFFFULL)
    {
        if (state.vmcs_link_pointer == 0ULL || (state.vmcs_link_pointer & 0xFFFULL) != 0ULL ||
            (state.vmcs_link_pointer & PhysAddrUpperMask(caps.max_phys_addr_bits)) != 0ULL)
        {
            return VmcsValidationError::InvalidVmcsLinkPointer;
        }
    }

    return VmcsValidationError::Ok;
}

// ---------------------------------------------------------------------------
// 3. Intel VT-x VM-Exit Decoder
// ---------------------------------------------------------------------------

VmxDecodedExit DecodeVmxExit(u32 exit_reason, u64 exit_qualification, u64 guest_phys_addr, u32 instruction_len)
{
    VmxDecodedExit out{};
    out.basic_reason = static_cast<u16>(exit_reason & kVmxExitReasonMask);
    out.vm_entry_failure = (exit_reason & kVmxExitReasonVmEntryFailBit) != 0u;
    out.instruction_len = instruction_len;
    out.raw_qualification = exit_qualification;

    if (out.vm_entry_failure)
    {
        out.kind = VmxExitKind::VmEntryFailure;
        return out;
    }

    switch (out.basic_reason)
    {
    case kVmxExitExceptionNmi:
        out.kind = VmxExitKind::ExceptionNmi;
        break;
    case kVmxExitExternalIntr:
        out.kind = VmxExitKind::ExternalInterrupt;
        break;
    case kVmxExitTripleFault:
        out.kind = VmxExitKind::TripleFault;
        break;
    case kVmxExitCpuid:
        out.kind = VmxExitKind::Cpuid;
        break;
    case kVmxExitHlt:
        out.kind = VmxExitKind::Hlt;
        break;
    case kVmxExitVmcall:
        out.kind = VmxExitKind::Vmcall;
        break;
    case kVmxExitRdmsr:
        out.kind = VmxExitKind::Rdmsr;
        break;
    case kVmxExitWrmsr:
        out.kind = VmxExitKind::Wrmsr;
        break;
    case kVmxExitEptMisconfig:
        out.kind = VmxExitKind::EptMisconfig;
        break;
    case kVmxExitXsetbv:
        out.kind = VmxExitKind::Xsetbv;
        break;
    case kVmxExitIoInstruction:
    {
        out.kind = VmxExitKind::IoInstruction;
        const u64 sz_code = exit_qualification & 0x7ULL;
        if (sz_code == 0ULL)
        {
            out.io.access_bytes = 1u;
        }
        else if (sz_code == 1ULL)
        {
            out.io.access_bytes = 2u;
        }
        else if (sz_code == 3ULL)
        {
            out.io.access_bytes = 4u;
        }
        out.io.is_in = (exit_qualification & (1ULL << 3)) != 0ULL;
        out.io.is_string = (exit_qualification & (1ULL << 4)) != 0ULL;
        out.io.is_rep = (exit_qualification & (1ULL << 5)) != 0ULL;
        out.io.is_imm = (exit_qualification & (1ULL << 6)) != 0ULL;
        out.io.port = static_cast<u16>((exit_qualification >> 16u) & 0xFFFFULL);
        break;
    }
    case kVmxExitEptViolation:
    {
        out.kind = VmxExitKind::EptViolation;
        out.ept.guest_phys_addr = guest_phys_addr;
        out.ept.read = (exit_qualification & (1ULL << 0)) != 0ULL;
        out.ept.write = (exit_qualification & (1ULL << 1)) != 0ULL;
        out.ept.exec = (exit_qualification & (1ULL << 2)) != 0ULL;
        out.ept.ept_readable = (exit_qualification & (1ULL << 3)) != 0ULL;
        out.ept.ept_writable = (exit_qualification & (1ULL << 4)) != 0ULL;
        out.ept.ept_executable = (exit_qualification & (1ULL << 5)) != 0ULL;
        out.ept.ept_user_exec = (exit_qualification & (1ULL << 6)) != 0ULL;
        out.ept.present = out.ept.ept_readable || out.ept.ept_writable || out.ept.ept_executable;
        out.ept.gla_valid = (exit_qualification & (1ULL << 7)) != 0ULL;
        out.ept.gpa_translation = (exit_qualification & (1ULL << 8)) != 0ULL;
        break;
    }
    case kVmxExitCrAccess:
    {
        out.kind = VmxExitKind::CrAccess;
        out.cr.cr_number = static_cast<u8>(exit_qualification & 0xFULL);
        out.cr.access_type = static_cast<VmxCrAccessType>((exit_qualification >> 4u) & 0x3ULL);
        out.cr.lmsw_mem_operand = (exit_qualification & (1ULL << 6)) != 0ULL;
        out.cr.gpr = static_cast<u8>((exit_qualification >> 8u) & 0xFULL);
        out.cr.lmsw_source_data = static_cast<u16>((exit_qualification >> 16u) & 0xFFFFULL);
        break;
    }
    default:
        out.kind = VmxExitKind::Unknown;
        break;
    }

    return out;
}

// ---------------------------------------------------------------------------
// 4. AMD-V VMCB Validation & #VMEXIT Decoder
// ---------------------------------------------------------------------------

VmcbValidationError VmcbValidateControl(const VmcbControlArea& ctl, u32 max_asid, u8 max_phys_addr_bits)
{
    if (ctl.guest_asid == 0u)
    {
        return VmcbValidationError::ZeroAsid;
    }
    if (max_asid != 0u && ctl.guest_asid >= max_asid)
    {
        return VmcbValidationError::AsidOutOfRange;
    }
    // AMD64 APM Vol. 2 §15.5.1: VMRUN intercept bit MUST be set.
    if ((ctl.intercept_misc2 & kSvmInterceptVmrun) == 0u)
    {
        return VmcbValidationError::VmrunNotIntercepted;
    }

    const u64 upper_mask = PhysAddrUpperMask(max_phys_addr_bits);
    if ((ctl.intercept_misc1 & kSvmInterceptIoio) != 0u)
    {
        if (ctl.iopm_base_pa == 0ULL || (ctl.iopm_base_pa & 0xFFFULL) != 0ULL ||
            (ctl.iopm_base_pa & upper_mask) != 0ULL)
        {
            return VmcbValidationError::MisalignedIopm;
        }
    }
    if ((ctl.intercept_misc1 & kSvmInterceptMsr) != 0u)
    {
        if (ctl.msrpm_base_pa == 0ULL || (ctl.msrpm_base_pa & 0xFFFULL) != 0ULL ||
            (ctl.msrpm_base_pa & upper_mask) != 0ULL)
        {
            return VmcbValidationError::MisalignedMsrpm;
        }
    }
    if ((ctl.np_enable & ~0xFFULL) != 0ULL)
    {
        return VmcbValidationError::InvalidNpEnable;
    }
    if ((ctl.np_enable & kSvmNpEnableBit) != 0ULL && !ValidateNptCr3(ctl.n_cr3, max_phys_addr_bits))
    {
        return VmcbValidationError::InvalidNestedCr3;
    }
    return VmcbValidationError::Ok;
}

VmcbValidationError VmcbValidateState(const VmcbSaveArea& save)
{
    if ((save.efer & kEferSvme) == 0ULL)
    {
        return VmcbValidationError::EferSvmeClear;
    }
    const bool pg = (save.cr0 & kCr0Pg) != 0ULL;
    const bool pe = (save.cr0 & kCr0Pe) != 0ULL;
    if (pg && !pe)
    {
        return VmcbValidationError::Cr0PgWithoutPe;
    }

    const bool pae = (save.cr4 & kCr4Pae) != 0ULL;
    const bool lme = (save.efer & kEferLme) != 0ULL;
    const bool lma = (save.efer & kEferLma) != 0ULL;
    if (lma && (!lme || !pg || !pae))
    {
        return VmcbValidationError::EferLmaLmeMismatch;
    }
    if (pg && pae && lme && !lma)
    {
        return VmcbValidationError::EferLmaLmeMismatch;
    }

    if (!IsCanonicalAddress(save.rip))
    {
        return VmcbValidationError::NonCanonicalRip;
    }
    if (!IsCanonicalAddress(save.rsp))
    {
        return VmcbValidationError::NonCanonicalRsp;
    }
    if (!IsCanonicalAddress(save.gdtr.base))
    {
        return VmcbValidationError::NonCanonicalGdtrBase;
    }
    if (!IsCanonicalAddress(save.idtr.base))
    {
        return VmcbValidationError::NonCanonicalIdtrBase;
    }
    return VmcbValidationError::Ok;
}

VmcbValidationError VmcbValidate(const Vmcb& vmcb, u32 max_asid, u8 max_phys_addr_bits)
{
    const VmcbValidationError ctl_err = VmcbValidateControl(vmcb.control, max_asid, max_phys_addr_bits);
    if (ctl_err != VmcbValidationError::Ok)
    {
        return ctl_err;
    }
    return VmcbValidateState(vmcb.save);
}

SvmDecodedExit DecodeSvmExit(u64 exit_code, u64 exit_info1, u64 exit_info2)
{
    SvmDecodedExit out{};
    out.raw_exit_code = exit_code;
    out.exit_info1 = exit_info1;
    out.exit_info2 = exit_info2;

    if (exit_code == kSvmExitInvalid)
    {
        out.kind = SvmExitKind::Invalid;
        return out;
    }
    if (exit_code <= kSvmExitCr15Read)
    {
        out.kind = SvmExitKind::CrRead;
        out.cr_number = static_cast<u8>(exit_code - kSvmExitCr0Read);
        return out;
    }
    if (exit_code >= kSvmExitCr0Write && exit_code <= kSvmExitCr15Write)
    {
        out.kind = SvmExitKind::CrWrite;
        out.cr_number = static_cast<u8>(exit_code - kSvmExitCr0Write);
        return out;
    }
    if (exit_code >= kSvmExitExcpBase && exit_code <= kSvmExitExcpLast)
    {
        out.kind = SvmExitKind::Exception;
        out.exception_vector = static_cast<u8>(exit_code - kSvmExitExcpBase);
        return out;
    }

    switch (exit_code)
    {
    case kSvmExitIntr:
        out.kind = SvmExitKind::Intr;
        break;
    case kSvmExitNmi:
        out.kind = SvmExitKind::Nmi;
        break;
    case kSvmExitCpuid:
        out.kind = SvmExitKind::Cpuid;
        break;
    case kSvmExitHlt:
        out.kind = SvmExitKind::Hlt;
        break;
    case kSvmExitShutdown:
        out.kind = SvmExitKind::Shutdown;
        break;
    case kSvmExitVmrun:
        out.kind = SvmExitKind::Vmrun;
        break;
    case kSvmExitVmmcall:
        out.kind = SvmExitKind::Vmmcall;
        break;
    case kSvmExitMsr:
        out.kind = ((exit_info1 & 1ULL) != 0ULL) ? SvmExitKind::Wrmsr : SvmExitKind::Rdmsr;
        break;
    case kSvmExitIoio:
    {
        out.kind = SvmExitKind::Ioio;
        out.io.is_in = (exit_info1 & (1ULL << 0)) != 0ULL;
        out.io.is_string = (exit_info1 & (1ULL << 2)) != 0ULL;
        out.io.is_rep = (exit_info1 & (1ULL << 3)) != 0ULL;
        if ((exit_info1 & (1ULL << 4)) != 0ULL)
        {
            out.io.access_bytes = 1u;
        }
        else if ((exit_info1 & (1ULL << 5)) != 0ULL)
        {
            out.io.access_bytes = 2u;
        }
        else if ((exit_info1 & (1ULL << 6)) != 0ULL)
        {
            out.io.access_bytes = 4u;
        }
        out.io.port = static_cast<u16>((exit_info1 >> 16u) & 0xFFFFULL);
        out.io.next_rip = exit_info2;
        break;
    }
    case kSvmExitNpf:
    {
        out.kind = SvmExitKind::NestedPageFault;
        out.npf.fault_gpa = exit_info2;
        out.npf.present = (exit_info1 & kNptFaultPresent) != 0ULL;
        out.npf.write = (exit_info1 & kNptFaultWrite) != 0ULL;
        out.npf.user = (exit_info1 & kNptFaultUser) != 0ULL;
        out.npf.reserved_bit = (exit_info1 & kNptFaultReserved) != 0ULL;
        out.npf.exec = (exit_info1 & kNptFaultExec) != 0ULL;
        out.npf.final_gpa = (exit_info1 & kNptFaultFinal) != 0ULL;
        out.npf.guest_page_table = (exit_info1 & kNptFaultGpt) != 0ULL;
        break;
    }
    default:
        out.kind = SvmExitKind::Unknown;
        break;
    }

    return out;
}

// ---------------------------------------------------------------------------
// 5. Boot Self-Test
// ---------------------------------------------------------------------------

void HypervisorSelfTest()
{
    if (!TestVmxControlsAndVmcs())
    {
        EmitFail("vmx-controls-vmcs");
        return;
    }
    EmitPass("vmx-controls-vmcs");

    if (!TestVmxAndSvmExitDecode())
    {
        EmitFail("vmx-svm-exit-decode");
        return;
    }
    EmitPass("vmx-svm-exit-decode");

    if (!TestSvmVmcbValidation())
    {
        EmitFail("svm-vmcb-contract");
        return;
    }
    EmitPass("svm-vmcb-contract");

    if (!TestEptAndNptMapper())
    {
        EmitFail("ept-npt-4level");
        return;
    }
    EmitPass("ept-npt-4level");

    EmitPass("all");
}

} // namespace duetos::virt
