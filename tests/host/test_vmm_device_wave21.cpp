// tests/host/test_vmm_device_wave21.cpp
//
// Wave 21 Track 12 hosted unit tests for `/dev/kvm`-style VMM VM/vCPU lifecycle
// and flat guest boot harness (`kernel/virt/vmm_device.{h,cpp}`):
//   1. Intel VMX + AMD SVM VM & vCPU lifecycle, capacity limits, & pool cleanup
//   2. Generation-tagged handle ABA rejection after `DestroyVm` & slot reuse
//   3. `SetUserMemoryRegion` alignment, canonical GPA, overlap, W^X, & slot delete
//   4. `GetRegs`/`SetRegs` & `GetSregs`/`SetSregs` Wave 20 VMCS/VMCB validation
//   5. Flat guest binary boot (`"OK\n"` via `OUT 0xE9` -> `IN` -> RAM -> MMIO ->
//      `CPUID` -> `HLT`), EPT/NPT permission faults, `StepLimit`, `Shutdown`, &
//      `InternalError` across both Intel VMX and AMD SVM
//   6. Boot self-test `VmmDeviceSelfTest()` single-line PASS output in `g_crypto_serial`

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "virt/vmm_device.h"

#include <cstring>
#include <string>

namespace
{

using namespace duetos;
using namespace duetos::virt;

// Kept in static storage so host stack frames stay tiny.
VmmManager g_vmm{};
alignas(4096) u8 g_caller_ram[2u * kEptPageSize] = {};

// ===========================================================================
// 1. Intel VMX & AMD SVM VM / vCPU Lifecycle & Capacity Bounds
// ===========================================================================

void TestVmAndVcpuLifecycleAndLimits()
{
    g_vmm.Reset();
    EXPECT_EQ(g_vmm.ActiveVmCount(), 0u);
    EXPECT_EQ(g_vmm.EptPoolUsedPages(), 0u);

    // Null output pointer rejected.
    EXPECT_EQ(g_vmm.CreateVm(VmmBackendKind::IntelVmx, nullptr), VmmStatus::InvalidArg);

    // Create kVmmMaxVms VMs mixing Intel VMX and AMD SVM.
    u32 vms[kVmmMaxVms] = {};
    for (u32 i = 0u; i < kVmmMaxVms; ++i)
    {
        const VmmBackendKind kind = ((i & 1u) == 0u) ? VmmBackendKind::IntelVmx : VmmBackendKind::AmdSvm;
        EXPECT_EQ(g_vmm.CreateVm(kind, &vms[i]), VmmStatus::Ok);
        EXPECT_NE(vms[i], kVmmInvalidHandle);

        VmmBackendKind queried = VmmBackendKind::IntelVmx;
        EXPECT_EQ(g_vmm.GetVmBackend(vms[i], &queried), VmmStatus::Ok);
        EXPECT_EQ(queried, kind);
    }
    EXPECT_EQ(g_vmm.ActiveVmCount(), kVmmMaxVms);
    EXPECT_EQ(g_vmm.EptPoolUsedPages(), kVmmMaxVms); // 1 root PML4 per VM

    // Exceeding kVmmMaxVms must return LimitReached.
    u32 overflow_vm = kVmmInvalidHandle;
    EXPECT_EQ(g_vmm.CreateVm(VmmBackendKind::IntelVmx, &overflow_vm), VmmStatus::LimitReached);
    EXPECT_EQ(overflow_vm, kVmmInvalidHandle);

    // Create kVmmMaxVcpusPerVm vCPUs on VM 0 (Intel VMX) and VM 1 (AMD SVM).
    EXPECT_EQ(g_vmm.CreateVcpu(vms[0], nullptr), VmmStatus::InvalidArg);
    u32 vmx_vcpus[kVmmMaxVcpusPerVm] = {};
    u32 svm_vcpus[kVmmMaxVcpusPerVm] = {};
    for (u32 c = 0u; c < kVmmMaxVcpusPerVm; ++c)
    {
        EXPECT_EQ(g_vmm.CreateVcpu(vms[0], &vmx_vcpus[c]), VmmStatus::Ok);
        EXPECT_EQ(g_vmm.CreateVcpu(vms[1], &svm_vcpus[c]), VmmStatus::Ok);
    }
    u32 overflow_vcpu = kVmmInvalidHandle;
    EXPECT_EQ(g_vmm.CreateVcpu(vms[0], &overflow_vcpu), VmmStatus::LimitReached);
    EXPECT_EQ(g_vmm.CreateVcpu(vms[1], &overflow_vcpu), VmmStatus::LimitReached);

    // Handle kind confusion: VM handle rejected by vCPU API and vice versa.
    VmmRegs regs{};
    EXPECT_EQ(g_vmm.GetRegs(vms[0], &regs), VmmStatus::InvalidHandle);
    EXPECT_EQ(g_vmm.DestroyVm(vmx_vcpus[0]), VmmStatus::InvalidHandle);

    // Destroy all VMs and verify full EPT/NPT pool reclamation.
    for (u32 i = 0u; i < kVmmMaxVms; ++i)
    {
        EXPECT_EQ(g_vmm.DestroyVm(vms[i]), VmmStatus::Ok);
    }
    EXPECT_EQ(g_vmm.ActiveVmCount(), 0u);
    EXPECT_EQ(g_vmm.EptPoolUsedPages(), 0u);
}

// ===========================================================================
// 2. Generation-Tagged Handle ABA Rejection after DestroyVm
// ===========================================================================

void TestGenerationHandleAbaRejection()
{
    g_vmm.Reset();

    u32 vm1 = kVmmInvalidHandle;
    u32 vcpu1 = kVmmInvalidHandle;
    EXPECT_EQ(g_vmm.CreateVm(VmmBackendKind::IntelVmx, &vm1), VmmStatus::Ok);
    EXPECT_EQ(g_vmm.CreateVcpu(vm1, &vcpu1), VmmStatus::Ok);

    EXPECT_EQ(g_vmm.DestroyVm(vm1), VmmStatus::Ok);
    // Double destroy rejected.
    EXPECT_EQ(g_vmm.DestroyVm(vm1), VmmStatus::InvalidHandle);

    // Immediately recreate VM + vCPU — reuses internal slot 0 / vCPU 0 with a new generation.
    u32 vm2 = kVmmInvalidHandle;
    u32 vcpu2 = kVmmInvalidHandle;
    EXPECT_EQ(g_vmm.CreateVm(VmmBackendKind::AmdSvm, &vm2), VmmStatus::Ok);
    EXPECT_EQ(g_vmm.CreateVcpu(vm2, &vcpu2), VmmStatus::Ok);
    EXPECT_NE(vm2, vm1);
    EXPECT_NE(vcpu2, vcpu1);

    // All stale vm1 operations must be rejected (ABA-safe) without disturbing vm2.
    u32 tmp_vcpu = kVmmInvalidHandle;
    VmmMemoryRegion slot{};
    slot.slot = 0u;
    slot.guest_phys_addr = 0x1000ULL;
    slot.memory_size = kEptPageSize4K;
    slot.perms_rwx = kEptPermRw;
    const u8 dummy = 0x90u;

    EXPECT_EQ(g_vmm.CreateVcpu(vm1, &tmp_vcpu), VmmStatus::InvalidHandle);
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm1, slot), VmmStatus::InvalidHandle);
    EXPECT_EQ(g_vmm.LoadFlatGuestBinary(vm1, 0x1000ULL, &dummy, 1u), VmmStatus::InvalidHandle);
    EXPECT_EQ(g_vmm.DestroyVm(vm1), VmmStatus::InvalidHandle);

    // All stale vcpu1 operations must be rejected without disturbing vcpu2.
    VmmRegs regs{};
    VmmSregs sregs{};
    VmmExitInfo ex{};
    EXPECT_EQ(g_vmm.GetRegs(vcpu1, &regs), VmmStatus::InvalidHandle);
    EXPECT_EQ(g_vmm.SetRegs(vcpu1, regs), VmmStatus::InvalidHandle);
    EXPECT_EQ(g_vmm.GetSregs(vcpu1, &sregs), VmmStatus::InvalidHandle);
    EXPECT_EQ(g_vmm.SetSregs(vcpu1, sregs), VmmStatus::InvalidHandle);
    EXPECT_EQ(g_vmm.RunVcpu(vcpu1, 1u, &ex), VmmStatus::InvalidHandle);

    // Active vm2 and vcpu2 remain fully intact.
    VmmBackendKind kind = VmmBackendKind::IntelVmx;
    EXPECT_EQ(g_vmm.GetVmBackend(vm2, &kind), VmmStatus::Ok);
    EXPECT_EQ(kind, VmmBackendKind::AmdSvm);
    EXPECT_EQ(g_vmm.GetRegs(vcpu2, &regs), VmmStatus::Ok);
    EXPECT_EQ(g_vmm.DestroyVm(vm2), VmmStatus::Ok);
    EXPECT_EQ(g_vmm.EptPoolUsedPages(), 0u);
}

// ===========================================================================
// 3. Memory Slot Validation (Alignment, Bounds, Overlap, W^X, Deletion)
// ===========================================================================

void TestMemoryRegionValidationAndMapping()
{
    g_vmm.Reset();

    u32 vm = kVmmInvalidHandle;
    EXPECT_EQ(g_vmm.CreateVm(VmmBackendKind::IntelVmx, &vm), VmmStatus::Ok);

    // Invalid slot index.
    VmmMemoryRegion r{};
    r.slot = kVmmMaxMemSlots;
    r.guest_phys_addr = 0x1000ULL;
    r.memory_size = kEptPageSize4K;
    r.perms_rwx = kEptPermRw;
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, r), VmmStatus::InvalidArg);

    // Zero size on inactive slot rejected.
    r.slot = 0u;
    r.memory_size = 0ULL;
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, r), VmmStatus::InvalidArg);

    // Misaligned GPA and misaligned size rejected.
    r.guest_phys_addr = 0x1004ULL;
    r.memory_size = kEptPageSize4K;
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, r), VmmStatus::Misaligned);
    r.guest_phys_addr = 0x1000ULL;
    r.memory_size = 2048ULL;
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, r), VmmStatus::Misaligned);

    // Non-canonical / out-of-range GPA rejected.
    r.memory_size = kEptPageSize4K;
    r.guest_phys_addr = 0x0001800000000000ULL;
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, r), VmmStatus::OutOfRange);
    r.guest_phys_addr = 0x0000800000000000ULL;
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, r), VmmStatus::OutOfRange);

    // W^X violation (RWX) rejected.
    r.guest_phys_addr = 0x1000ULL;
    r.memory_size = kEptPageSize4K;
    r.perms_rwx = kEptPermRwx;
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, r), VmmStatus::WxViolation);

    // Empty / write-only perms rejected.
    r.perms_rwx = kEptPermNone;
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, r), VmmStatus::InvalidPerms);
    r.perms_rwx = kEptPermWrite;
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, r), VmmStatus::InvalidPerms);

    // Map slot 0 at [0x2000, 0x4000) RX (2 pages).
    r.slot = 0u;
    r.guest_phys_addr = 0x2000ULL;
    r.memory_size = 2ULL * kEptPageSize4K;
    r.perms_rwx = kEptPermRx;
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, r), VmmStatus::Ok);

    // Verify GPA translation through EPT: exec/read allowed, write denied.
    u64 hpa = 0ULL;
    u64 fault = 0ULL;
    EXPECT_EQ(g_vmm.TranslateGuestAddress(vm, 0x2345ULL, kEptPermExec, &hpa, &fault), VmmStatus::Ok);
    EXPECT_EQ(hpa & 0xFFFULL, 0x345ULL);
    EXPECT_EQ(g_vmm.TranslateGuestAddress(vm, 0x2345ULL, kEptPermWrite, &hpa, &fault), VmmStatus::InvalidPerms);
    EXPECT_NE(fault & kEptFaultWrite, 0ULL);

    // Overlapping slot 1 rejected (exact, head overlap, tail overlap, enclosing).
    VmmMemoryRegion ov{};
    ov.slot = 1u;
    ov.perms_rwx = kEptPermRw;

    ov.guest_phys_addr = 0x2000ULL;
    ov.memory_size = kEptPageSize4K;
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, ov), VmmStatus::Overlap);

    ov.guest_phys_addr = 0x1000ULL;
    ov.memory_size = 2ULL * kEptPageSize4K; // [0x1000, 0x3000) overlaps [0x2000, 0x4000)
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, ov), VmmStatus::Overlap);

    ov.guest_phys_addr = 0x3000ULL;
    ov.memory_size = 2ULL * kEptPageSize4K; // [0x3000, 0x5000) overlaps [0x2000, 0x4000)
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, ov), VmmStatus::Overlap);

    ov.guest_phys_addr = 0x1000ULL;
    ov.memory_size = 4ULL * kEptPageSize4K; // [0x1000, 0x5000) encloses [0x2000, 0x4000)
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, ov), VmmStatus::Overlap);

    // Adjacent non-overlapping slot 1 with caller-owned backing succeeds.
    std::memset(g_caller_ram, 0xAB, sizeof(g_caller_ram));
    ov.guest_phys_addr = 0x4000ULL;
    ov.memory_size = 2ULL * kEptPageSize4K;
    ov.host_backing = g_caller_ram;
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, ov), VmmStatus::Ok);

    u8 check_byte = 0u;
    EXPECT_EQ(g_vmm.ReadGuestMemory(vm, 0x4123ULL, &check_byte, 1u), VmmStatus::Ok);
    EXPECT_EQ(check_byte, 0xABu);

    // Delete slot 0 via memory_size == 0 -> unmapped from EPT.
    VmmMemoryRegion del{};
    del.slot = 0u;
    del.memory_size = 0ULL;
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, del), VmmStatus::Ok);
    EXPECT_EQ(g_vmm.TranslateGuestAddress(vm, 0x2000ULL, kEptPermRead, &hpa, &fault), VmmStatus::NotMapped);

    EXPECT_EQ(g_vmm.DestroyVm(vm), VmmStatus::Ok);
    EXPECT_EQ(g_vmm.EptPoolUsedPages(), 0u);
}

// ===========================================================================
// 4. VMCS & VMCB Guest-State Validation via SetRegs / SetSregs
// ===========================================================================

void TestVmcsAndVmcbGuestStateValidation()
{
    g_vmm.Reset();

    // --- Intel VMX ---
    u32 vmx_vm = kVmmInvalidHandle;
    u32 vmx_cpu = kVmmInvalidHandle;
    EXPECT_EQ(g_vmm.CreateVm(VmmBackendKind::IntelVmx, &vmx_vm), VmmStatus::Ok);
    EXPECT_EQ(g_vmm.CreateVcpu(vmx_vm, &vmx_cpu), VmmStatus::Ok);

    VmmRegs regs{};
    EXPECT_EQ(g_vmm.GetRegs(vmx_cpu, &regs), VmmStatus::Ok);
    regs.rax = 0x1111222233334444ULL;
    regs.r8 = 0x88889999AAAABBBBULL;
    regs.r15 = 0xF0F0E1E1D2D2C3C3ULL;
    regs.rip = 0x0000000000004000ULL;
    regs.rsp = 0x0000000000009000ULL;
    regs.rflags = kRflagsFixed1 | (1ULL << 9u);
    EXPECT_EQ(g_vmm.SetRegs(vmx_cpu, regs), VmmStatus::Ok);

    VmmRegs roundtrip{};
    EXPECT_EQ(g_vmm.GetRegs(vmx_cpu, &roundtrip), VmmStatus::Ok);
    EXPECT_EQ(roundtrip.rax, regs.rax);
    EXPECT_EQ(roundtrip.r8, regs.r8);
    EXPECT_EQ(roundtrip.r15, regs.r15);
    EXPECT_EQ(roundtrip.rip, regs.rip);
    EXPECT_EQ(roundtrip.rsp, regs.rsp);
    EXPECT_EQ(roundtrip.rflags, regs.rflags);

    // Non-canonical RIP rejected and previous RIP preserved.
    VmmRegs bad_regs = regs;
    bad_regs.rip = 0x0001800000000000ULL;
    EXPECT_EQ(g_vmm.SetRegs(vmx_cpu, bad_regs), VmmStatus::InvalidState);
    VmcsValidationError vmcs_err = VmcsValidationError::Ok;
    EXPECT_EQ(g_vmm.GetLastVmcsError(vmx_cpu, &vmcs_err), VmmStatus::Ok);
    EXPECT_EQ(vmcs_err, VmcsValidationError::NonCanonicalRip);

    EXPECT_EQ(g_vmm.GetRegs(vmx_cpu, &roundtrip), VmmStatus::Ok);
    EXPECT_EQ(roundtrip.rip, 0x0000000000004000ULL);

    // Invalid RFLAGS (bit 1 clear) rejected.
    bad_regs = regs;
    bad_regs.rflags = 0ULL;
    EXPECT_EQ(g_vmm.SetRegs(vmx_cpu, bad_regs), VmmStatus::InvalidState);
    EXPECT_EQ(g_vmm.GetLastVmcsError(vmx_cpu, &vmcs_err), VmmStatus::Ok);
    EXPECT_EQ(vmcs_err, VmcsValidationError::InvalidRflags);

    // Invalid CR0 (PG without PE / CR0_FIXED0 violation) rejected transactionally.
    VmmSregs sregs{};
    EXPECT_EQ(g_vmm.GetSregs(vmx_cpu, &sregs), VmmStatus::Ok);
    const u64 orig_cr0 = sregs.cr0;
    VmmSregs bad_sregs = sregs;
    bad_sregs.cr0 = kCr0Pg;
    EXPECT_EQ(g_vmm.SetSregs(vmx_cpu, bad_sregs), VmmStatus::InvalidState);
    EXPECT_EQ(g_vmm.GetLastVmcsError(vmx_cpu, &vmcs_err), VmmStatus::Ok);
    EXPECT_EQ(vmcs_err, VmcsValidationError::Cr0Fixed0Violation);

    // IA-32e without PAE rejected.
    bad_sregs = sregs;
    bad_sregs.cr4 &= ~kCr4Pae;
    EXPECT_EQ(g_vmm.SetSregs(vmx_cpu, bad_sregs), VmmStatus::InvalidState);
    EXPECT_EQ(g_vmm.GetLastVmcsError(vmx_cpu, &vmcs_err), VmmStatus::Ok);
    EXPECT_EQ(vmcs_err, VmcsValidationError::Ia32eRequiresPgAndPae);

    // CS L+D both set rejected.
    bad_sregs = sregs;
    bad_sregs.cs.access_rights = kSegArLongModeBit | kSegArDefaultOpBit;
    EXPECT_EQ(g_vmm.SetSregs(vmx_cpu, bad_sregs), VmmStatus::InvalidState);
    EXPECT_EQ(g_vmm.GetLastVmcsError(vmx_cpu, &vmcs_err), VmmStatus::Ok);
    EXPECT_EQ(vmcs_err, VmcsValidationError::CsLongAndDefaultBothSet);

    // Non-canonical GDTR base rejected.
    bad_sregs = sregs;
    bad_sregs.gdtr.base = 0x1234000000000000ULL;
    EXPECT_EQ(g_vmm.SetSregs(vmx_cpu, bad_sregs), VmmStatus::InvalidState);
    EXPECT_EQ(g_vmm.GetLastVmcsError(vmx_cpu, &vmcs_err), VmmStatus::Ok);
    EXPECT_EQ(vmcs_err, VmcsValidationError::NonCanonicalGdtrBase);

    // Original sregs intact after all rejected mutations.
    VmmSregs sregs_after{};
    EXPECT_EQ(g_vmm.GetSregs(vmx_cpu, &sregs_after), VmmStatus::Ok);
    EXPECT_EQ(sregs_after.cr0, orig_cr0);

    // --- AMD SVM ---
    u32 svm_vm = kVmmInvalidHandle;
    u32 svm_cpu = kVmmInvalidHandle;
    EXPECT_EQ(g_vmm.CreateVm(VmmBackendKind::AmdSvm, &svm_vm), VmmStatus::Ok);
    EXPECT_EQ(g_vmm.CreateVcpu(svm_vm, &svm_cpu), VmmStatus::Ok);

    VmmSregs svm_sregs{};
    EXPECT_EQ(g_vmm.GetSregs(svm_cpu, &svm_sregs), VmmStatus::Ok);

    // Missing EFER.SVME rejected.
    VmmSregs bad_svm_sregs = svm_sregs;
    bad_svm_sregs.efer &= ~kEferSvme;
    EXPECT_EQ(g_vmm.SetSregs(svm_cpu, bad_svm_sregs), VmmStatus::InvalidState);
    VmcbValidationError vmcb_err = VmcbValidationError::Ok;
    EXPECT_EQ(g_vmm.GetLastVmcbError(svm_cpu, &vmcb_err), VmmStatus::Ok);
    EXPECT_EQ(vmcb_err, VmcbValidationError::EferSvmeClear);

    // CR0.PG without CR0.PE rejected.
    bad_svm_sregs = svm_sregs;
    bad_svm_sregs.cr0 = kCr0Pg;
    EXPECT_EQ(g_vmm.SetSregs(svm_cpu, bad_svm_sregs), VmmStatus::InvalidState);
    EXPECT_EQ(g_vmm.GetLastVmcbError(svm_cpu, &vmcb_err), VmmStatus::Ok);
    EXPECT_EQ(vmcb_err, VmcbValidationError::Cr0PgWithoutPe);

    // Non-canonical RIP on AMD SVM rejected.
    VmmRegs svm_regs{};
    EXPECT_EQ(g_vmm.GetRegs(svm_cpu, &svm_regs), VmmStatus::Ok);
    svm_regs.rip = 0x0000800000000000ULL;
    EXPECT_EQ(g_vmm.SetRegs(svm_cpu, svm_regs), VmmStatus::InvalidState);
    EXPECT_EQ(g_vmm.GetLastVmcbError(svm_cpu, &vmcb_err), VmmStatus::Ok);
    EXPECT_EQ(vmcb_err, VmcbValidationError::NonCanonicalRip);

    EXPECT_EQ(g_vmm.DestroyVm(vmx_vm), VmmStatus::Ok);
    EXPECT_EQ(g_vmm.DestroyVm(svm_vm), VmmStatus::Ok);
    EXPECT_EQ(g_vmm.EptPoolUsedPages(), 0u);
}

// ===========================================================================
// 5. Flat Guest Binary Boot (Intel VMX): "OK\n" OUT 0xE9 -> IN -> RAM ->
//    MMIO Write/Read -> CPUID -> HLT -> EPT Permission Faults & Preemption
// ===========================================================================

void TestIntelVmxFlatGuestBootAndFaults()
{
    g_vmm.Reset();

    u32 vm = kVmmInvalidHandle;
    u32 vcpu = kVmmInvalidHandle;
    EXPECT_EQ(g_vmm.CreateVm(VmmBackendKind::IntelVmx, &vm), VmmStatus::Ok);
    EXPECT_EQ(g_vmm.CreateVcpu(vm, &vcpu), VmmStatus::Ok);

    // Slot 0: RX code page at 0x1000
    VmmMemoryRegion code_slot{};
    code_slot.slot = 0u;
    code_slot.guest_phys_addr = 0x1000ULL;
    code_slot.memory_size = kEptPageSize4K;
    code_slot.perms_rwx = kEptPermRx;
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, code_slot), VmmStatus::Ok);

    // Slot 1: RW data page at 0x2000
    VmmMemoryRegion data_slot{};
    data_slot.slot = 1u;
    data_slot.guest_phys_addr = 0x2000ULL;
    data_slot.memory_size = kEptPageSize4K;
    data_slot.perms_rwx = kEptPermRw;
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, data_slot), VmmStatus::Ok);

    // Slot 2: explicit custom MMIO window at 0x40000000
    VmmMemoryRegion mmio_slot{};
    mmio_slot.slot = 2u;
    mmio_slot.guest_phys_addr = 0x40000000ULL;
    mmio_slot.memory_size = kEptPageSize4K;
    mmio_slot.is_mmio = true;
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, mmio_slot), VmmStatus::Ok);

    // Flat guest image:
    //   0x1000: MOV AL, 'O'          ; B0 4F
    //   0x1002: OUT 0xE9, AL         ; E6 E9
    //   0x1004: MOV AL, 'K'          ; B0 4B
    //   0x1006: OUT 0xE9, AL         ; E6 E9
    //   0x1008: MOV AL, '\n'         ; B0 0A
    //   0x100A: OUT 0xE9, AL         ; E6 E9
    //   0x100C: IN  AL, 0x64         ; E4 64         -> IoIn (host injects 0x5A)
    //   0x100E: MOV EDI, 0x2000      ; BF 00 20 00 00
    //   0x1013: MOV [RDI], AL        ; 88 07         -> guest RAM write
    //   0x1015: MOV BL, [RDI]        ; 8A 1F         -> guest RAM read (BL = 0x5A)
    //   0x1017: MOV EDI, 0xFEE00020  ; BF 20 00 E0 FE
    //   0x101C: MOV EAX, 0xDEADBEEF  ; B8 EF BE AD DE
    //   0x1021: MOV [RDI], EAX       ; 89 07         -> MmioWrite (default aperture)
    //   0x1023: MOV ESI, 0x40000010  ; BE 10 00 00 40
    //   0x1028: MOV ECX, [RSI]       ; 8B 0E         -> MmioRead (custom slot, host injects 0xCAFEBABE)
    //   0x102A: MOV EAX, 0x40000000  ; B8 00 00 00 40
    //   0x102F: CPUID                ; 0F A2         -> Cpuid exit
    //   0x1031: HLT                  ; F4            -> Hlt exit
    //   0x1032: MOV EDI, 0x1000      ; BF 00 10 00 00
    //   0x1037: MOV [RDI], EAX       ; 89 07         -> EPT write violation on RX code page!
    static constexpr u8 kGuest[] = {
        0xB0u, 0x4Fu, 0xE6u, 0xE9u, 0xB0u, 0x4Bu, 0xE6u, 0xE9u, 0xB0u, 0x0Au, 0xE6u, 0xE9u, 0xE4u, 0x64u, 0xBFu,
        0x00u, 0x20u, 0x00u, 0x00u, 0x88u, 0x07u, 0x8Au, 0x1Fu, 0xBFu, 0x20u, 0x00u, 0xE0u, 0xFEu, 0xB8u, 0xEFu,
        0xBEu, 0xADu, 0xDEu, 0x89u, 0x07u, 0xBEu, 0x10u, 0x00u, 0x00u, 0x40u, 0x8Bu, 0x0Eu, 0xB8u, 0x00u, 0x00u,
        0x00u, 0x40u, 0x0Fu, 0xA2u, 0xF4u, 0xBFu, 0x00u, 0x10u, 0x00u, 0x00u, 0x89u, 0x07u,
    };

    // Loading into unmapped GPA must fail cleanly without partial copy.
    EXPECT_EQ(g_vmm.LoadFlatGuestBinary(vm, 0x9000ULL, kGuest, sizeof(kGuest)), VmmStatus::NotMapped);
    EXPECT_EQ(g_vmm.LoadFlatGuestBinary(vm, 0x1000ULL, kGuest, sizeof(kGuest)), VmmStatus::Ok);

    // 1) Collect "OK\n" from OUT 0xE9, AL
    std::string console_out;
    VmmExitInfo ex{};
    for (u32 i = 0u; i < 3u; ++i)
    {
        EXPECT_EQ(g_vmm.RunVcpu(vcpu, 16u, &ex), VmmStatus::Ok);
        EXPECT_EQ(ex.reason, VmmExitReason::IoOut);
        EXPECT_EQ(ex.io.port, 0xE9u);
        EXPECT_EQ(ex.io.access_bytes, 1u);
        EXPECT_TRUE(ex.io.is_imm);
        EXPECT_FALSE(ex.io.is_in);
        EXPECT_EQ(ex.vmx_exit.kind, VmxExitKind::IoInstruction);
        EXPECT_EQ(ex.vmx_exit.io.port, 0xE9u);
        console_out.push_back(static_cast<char>(ex.io.data & 0xFFu));
    }
    EXPECT_STREQ(console_out.c_str(), "OK\n");

    // 2) IN AL, 0x64 -> fail closed if RunVcpu re-entered before CompleteIoIn(0x5A)
    EXPECT_EQ(g_vmm.RunVcpu(vcpu, 16u, &ex), VmmStatus::Ok);
    EXPECT_EQ(ex.reason, VmmExitReason::IoIn);
    EXPECT_EQ(ex.io.port, 0x64u);
    EXPECT_EQ(ex.io.access_bytes, 1u);
    EXPECT_TRUE(ex.io.is_in);
    EXPECT_EQ(g_vmm.RunVcpu(vcpu, 16u, &ex), VmmStatus::InvalidState);
    EXPECT_EQ(g_vmm.CompleteIoIn(vcpu, 0x5Au), VmmStatus::Ok);

    // 3) RAM write/read executes transparently, then MMIO write at 0xFEE00020
    EXPECT_EQ(g_vmm.RunVcpu(vcpu, 16u, &ex), VmmStatus::Ok);
    EXPECT_EQ(ex.reason, VmmExitReason::MmioWrite);
    EXPECT_EQ(ex.mmio.gpa, 0xFEE00020ULL);
    EXPECT_EQ(ex.mmio.access_bytes, 4u);
    EXPECT_TRUE(ex.mmio.is_write);
    EXPECT_EQ(ex.mmio.data, 0xDEADBEEFULL);

    // Verify guest RAM at 0x2000 received 0x5A and BL loaded 0x5A.
    u8 ram_byte = 0u;
    EXPECT_EQ(g_vmm.ReadGuestMemory(vm, 0x2000ULL, &ram_byte, 1u), VmmStatus::Ok);
    EXPECT_EQ(ram_byte, 0x5Au);
    VmmRegs regs{};
    EXPECT_EQ(g_vmm.GetRegs(vcpu, &regs), VmmStatus::Ok);
    EXPECT_EQ(regs.rbx & 0xFFULL, 0x5AULL);

    // 4) Custom MMIO read at 0x40000010 -> fail closed if RunVcpu re-entered before CompleteMmioRead(0xCAFEBABE)
    EXPECT_EQ(g_vmm.RunVcpu(vcpu, 16u, &ex), VmmStatus::Ok);
    EXPECT_EQ(ex.reason, VmmExitReason::MmioRead);
    EXPECT_EQ(ex.mmio.gpa, 0x40000010ULL);
    EXPECT_EQ(ex.mmio.access_bytes, 4u);
    EXPECT_FALSE(ex.mmio.is_write);
    EXPECT_EQ(ex.mmio.dest_reg, 1u); // ECX
    EXPECT_EQ(g_vmm.RunVcpu(vcpu, 16u, &ex), VmmStatus::InvalidState);
    EXPECT_EQ(g_vmm.CompleteMmioRead(vcpu, 0xCAFEBABEULL), VmmStatus::Ok);

    EXPECT_EQ(g_vmm.GetRegs(vcpu, &regs), VmmStatus::Ok);
    EXPECT_EQ(regs.rcx, 0xCAFEBABEULL);

    // 5) CPUID exit
    EXPECT_EQ(g_vmm.RunVcpu(vcpu, 16u, &ex), VmmStatus::Ok);
    EXPECT_EQ(ex.reason, VmmExitReason::Cpuid);
    EXPECT_EQ(ex.cpuid.leaf, 0x40000000u);
    EXPECT_EQ(ex.vmx_exit.kind, VmxExitKind::Cpuid);

    // 6) HLT exit
    EXPECT_EQ(g_vmm.RunVcpu(vcpu, 16u, &ex), VmmStatus::Ok);
    EXPECT_EQ(ex.reason, VmmExitReason::Hlt);
    EXPECT_EQ(ex.vmx_exit.kind, VmxExitKind::Hlt);

    // 7) Deliberate write to RX code page (0x1000) -> EPT permission violation!
    EXPECT_EQ(g_vmm.RunVcpu(vcpu, 16u, &ex), VmmStatus::Ok);
    EXPECT_EQ(ex.reason, VmmExitReason::EptViolation);
    EXPECT_EQ(ex.ept.gpa, 0x1000ULL);
    EXPECT_TRUE(ex.ept.write);
    EXPECT_TRUE(ex.ept.present);
    EXPECT_EQ(ex.vmx_exit.kind, VmxExitKind::EptViolation);
    EXPECT_TRUE(ex.vmx_exit.ept.write);
    EXPECT_TRUE(ex.vmx_exit.ept.ept_readable);
    EXPECT_FALSE(ex.vmx_exit.ept.ept_writable);
    EXPECT_TRUE(ex.vmx_exit.ept.ept_executable);

    // 8) Execute from non-exec RW data page (0x2000) -> EPT exec permission fault!
    EXPECT_EQ(g_vmm.GetRegs(vcpu, &regs), VmmStatus::Ok);
    regs.rip = 0x2000ULL;
    EXPECT_EQ(g_vmm.SetRegs(vcpu, regs), VmmStatus::Ok);
    EXPECT_EQ(g_vmm.RunVcpu(vcpu, 4u, &ex), VmmStatus::Ok);
    EXPECT_EQ(ex.reason, VmmExitReason::EptViolation);
    EXPECT_EQ(ex.ept.gpa, 0x2000ULL);
    EXPECT_TRUE(ex.ept.exec);
    EXPECT_TRUE(ex.ept.present);
    EXPECT_TRUE(ex.vmx_exit.ept.exec);
    EXPECT_FALSE(ex.vmx_exit.ept.ept_executable);

    // 9) Step-limit preemption (`JMP -2` = EB FE), `UD2` -> Shutdown, bad opcode -> InternalError.
    static constexpr u8 kEdgeOps[] = {
        0xEBu, 0xFEu, // 0x1100: JMP $ (infinite loop -> StepLimit)
        0x0Fu, 0x0Bu, // 0x1102: UD2   (-> Shutdown)
        0xF1u,        // 0x1104: unknown opcode (-> InternalError)
    };
    EXPECT_EQ(g_vmm.LoadFlatGuestBinary(vm, 0x1100ULL, kEdgeOps, sizeof(kEdgeOps)), VmmStatus::Ok);

    regs.rip = 0x1100ULL;
    EXPECT_EQ(g_vmm.SetRegs(vcpu, regs), VmmStatus::Ok);
    EXPECT_EQ(g_vmm.RunVcpu(vcpu, 5u, &ex), VmmStatus::Ok);
    EXPECT_EQ(ex.reason, VmmExitReason::StepLimit);
    EXPECT_EQ(ex.steps_executed, 5u);
    EXPECT_EQ(ex.rip, 0x1100ULL);

    regs.rip = 0x1102ULL;
    EXPECT_EQ(g_vmm.SetRegs(vcpu, regs), VmmStatus::Ok);
    EXPECT_EQ(g_vmm.RunVcpu(vcpu, 4u, &ex), VmmStatus::Ok);
    EXPECT_EQ(ex.reason, VmmExitReason::Shutdown);
    EXPECT_EQ(ex.vmx_exit.kind, VmxExitKind::TripleFault);

    regs.rip = 0x1104ULL;
    EXPECT_EQ(g_vmm.SetRegs(vcpu, regs), VmmStatus::Ok);
    EXPECT_EQ(g_vmm.RunVcpu(vcpu, 4u, &ex), VmmStatus::Ok);
    EXPECT_EQ(ex.reason, VmmExitReason::InternalError);
    EXPECT_EQ(ex.fault_opcode, 0xF1u);

    EXPECT_EQ(g_vmm.DestroyVm(vm), VmmStatus::Ok);
    EXPECT_EQ(g_vmm.EptPoolUsedPages(), 0u);
}

// ===========================================================================
// 6. Flat Guest Binary Boot (AMD SVM + NPT Fault)
// ===========================================================================

void TestAmdSvmFlatGuestBootAndNptFault()
{
    g_vmm.Reset();

    u32 vm = kVmmInvalidHandle;
    u32 vcpu = kVmmInvalidHandle;
    EXPECT_EQ(g_vmm.CreateVm(VmmBackendKind::AmdSvm, &vm), VmmStatus::Ok);
    EXPECT_EQ(g_vmm.CreateVcpu(vm, &vcpu), VmmStatus::Ok);

    VmmMemoryRegion code_slot{};
    code_slot.slot = 0u;
    code_slot.guest_phys_addr = 0x1000ULL;
    code_slot.memory_size = kEptPageSize4K;
    code_slot.perms_rwx = kEptPermRx;
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, code_slot), VmmStatus::Ok);

    // Guest using OUT DX, AL to emit "OK\n" on port 0xE9 -> MMIO write -> HLT -> NPT write fault.
    static constexpr u8 kSvmGuest[] = {
        0x66u, 0xBAu, 0xE9u, 0x00u,               // MOV DX, 0x00E9
        0xB0u, 0x4Fu, 0xEEu,                      // MOV AL, 'O'; OUT DX, AL
        0xB0u, 0x4Bu, 0xEEu,                      // MOV AL, 'K'; OUT DX, AL
        0xB0u, 0x0Au, 0xEEu,                      // MOV AL, '\n'; OUT DX, AL
        0xBFu, 0x00u, 0x00u, 0xC0u, 0xFEu,        // MOV EDI, 0xFEC00000 (IOAPIC MMIO)
        0xC7u, 0x07u, 0x44u, 0x33u, 0x22u, 0x11u, // MOV DWORD PTR [RDI], 0x11223344
        0xF4u,                                    // HLT
        0xBFu, 0x00u, 0x10u, 0x00u, 0x00u,        // MOV EDI, 0x1000 (RX code page)
        0xC6u, 0x07u, 0x99u,                      // MOV BYTE PTR [RDI], 0x99 -> NPT fault!
    };
    EXPECT_EQ(g_vmm.LoadFlatGuestBinary(vm, 0x1000ULL, kSvmGuest, sizeof(kSvmGuest)), VmmStatus::Ok);

    std::string out;
    VmmExitInfo ex{};
    for (u32 i = 0u; i < 3u; ++i)
    {
        EXPECT_EQ(g_vmm.RunVcpu(vcpu, 16u, &ex), VmmStatus::Ok);
        EXPECT_EQ(ex.reason, VmmExitReason::IoOut);
        EXPECT_EQ(ex.backend, VmmBackendKind::AmdSvm);
        EXPECT_EQ(ex.io.port, 0x00E9u);
        EXPECT_FALSE(ex.io.is_imm);
        EXPECT_EQ(ex.svm_exit.kind, SvmExitKind::Ioio);
        EXPECT_EQ(ex.svm_exit.io.port, 0x00E9u);
        out.push_back(static_cast<char>(ex.io.data & 0xFFu));
    }
    EXPECT_STREQ(out.c_str(), "OK\n");

    EXPECT_EQ(g_vmm.RunVcpu(vcpu, 16u, &ex), VmmStatus::Ok);
    EXPECT_EQ(ex.reason, VmmExitReason::MmioWrite);
    EXPECT_EQ(ex.mmio.gpa, 0xFEC00000ULL);
    EXPECT_EQ(ex.mmio.access_bytes, 4u);
    EXPECT_EQ(ex.mmio.data, 0x11223344ULL);

    EXPECT_EQ(g_vmm.RunVcpu(vcpu, 16u, &ex), VmmStatus::Ok);
    EXPECT_EQ(ex.reason, VmmExitReason::Hlt);
    EXPECT_EQ(ex.svm_exit.kind, SvmExitKind::Hlt);

    EXPECT_EQ(g_vmm.RunVcpu(vcpu, 16u, &ex), VmmStatus::Ok);
    EXPECT_EQ(ex.reason, VmmExitReason::EptViolation);
    EXPECT_EQ(ex.ept.gpa, 0x1000ULL);
    EXPECT_TRUE(ex.ept.write);
    EXPECT_TRUE(ex.ept.present);
    EXPECT_EQ(ex.svm_exit.kind, SvmExitKind::NestedPageFault);
    EXPECT_TRUE(ex.svm_exit.npf.present);
    EXPECT_TRUE(ex.svm_exit.npf.write);
    EXPECT_EQ(ex.svm_exit.npf.fault_gpa, 0x1000ULL);

    EXPECT_EQ(g_vmm.DestroyVm(vm), VmmStatus::Ok);
    EXPECT_EQ(g_vmm.EptPoolUsedPages(), 0u);
}

// ===========================================================================
// 7. Boot Self-Test `VmmDeviceSelfTest()`
// ===========================================================================

void TestBootSelfTest()
{
    g_crypto_serial.clear();
    VmmDeviceSelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[vmm-device-selftest] PASS (") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);

    // Verify single-line serial output.
    const std::string::size_type first_nl = g_crypto_serial.find('\n');
    EXPECT_TRUE(first_nl != std::string::npos);
    EXPECT_EQ(first_nl + 1u, g_crypto_serial.size());
}

} // namespace

int main()
{
    TestVmAndVcpuLifecycleAndLimits();
    TestGenerationHandleAbaRejection();
    TestMemoryRegionValidationAndMapping();
    TestVmcsAndVmcbGuestStateValidation();
    TestIntelVmxFlatGuestBootAndFaults();
    TestAmdSvmFlatGuestBootAndNptFault();
    TestBootSelfTest();
    return duetos_host_test::finish_main("test_vmm_device_wave21");
}
