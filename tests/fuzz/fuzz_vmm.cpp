// DuetOS — LibFuzzer harness for the freestanding x86-64 Hypervisor & VMM:
//   - kernel/virt/vmm_device.cpp (VmmManager VM/vCPU lifecycle, mem regions,
//                                 flat guest loader, x86-64 interpreter, VM-exits)
//   - kernel/virt/vmx_svm.cpp    (AdjustVmxControls, ValidateVmcsEntry, DecodeVmxExit,
//                                 VmcbValidate*, DecodeSvmExit)
//   - kernel/virt/ept_npt.cpp    (4-level Intel EPT & AMD NPT mapper, 2M split,
//                                 TranslateGpa, EPTP / nCR3 validation)
//
// Byte 0 selects the fuzz mode (`data[0] & 0x07u`). Heavy hypervisor objects
// (`VmmManager`, `EptPagePool`, `Vmcb`) live in static BSS so ASan stack frames
// stay tiny.

#include "debug/probes.h"
#include "virt/ept_npt.h"
#include "virt/vmm_device.h"
#include "virt/vmx_svm.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace duetos::debug
{
void ProbeFire(ProbeId, duetos::u64, duetos::u64) {}
} // namespace duetos::debug

namespace
{

using namespace duetos;
using namespace duetos::virt;

constexpr usize kFuzzMaxInputBytes = 8192u;
constexpr u64 kGuestCodeGpa = 0x00001000ULL;
constexpr u64 kGuestDataGpa = 0x00004000ULL;
constexpr u64 kGuestMmioGpa = 0xFEC00000ULL;

// Keep large hypervisor structures in static storage (never on stack).
VmmManager g_vmm{};
EptPagePool g_ept_pool{};
Vmcb g_vmcb{};
u8 g_read_buf[256]{};

u16 ReadLe16(const u8* p) noexcept
{
    return static_cast<u16>(static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u));
}

u32 ReadLe32(const u8* p) noexcept
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

u64 ReadLe64(const u8* p) noexcept
{
    return static_cast<u64>(ReadLe32(p)) | (static_cast<u64>(ReadLe32(p + 4u)) << 32u);
}

EptMemType DecodeMemType(u8 b) noexcept
{
    switch (b % 6u)
    {
    case 0u:
        return EptMemType::Uncacheable;
    case 1u:
        return EptMemType::WriteCombining;
    case 2u:
        return EptMemType::WriteThrough;
    case 3u:
        return EptMemType::WriteProtected;
    case 4u:
        return EptMemType::WriteBack;
    default:
        return static_cast<EptMemType>(b);
    }
}

void FuzzFlatGuestExecution(VmmBackendKind backend, const u8* buf, usize len) noexcept
{
    g_vmm.Reset();

    u32 vm_h = kVmmInvalidHandle;
    if (g_vmm.CreateVm(backend, &vm_h) != VmmStatus::Ok)
    {
        return;
    }
    u32 vcpu_h = kVmmInvalidHandle;
    if (g_vmm.CreateVcpu(vm_h, &vcpu_h) != VmmStatus::Ok)
    {
        (void)g_vmm.DestroyVm(vm_h);
        return;
    }

    // Slot 0: 8 KiB RX code window at 0x1000.
    VmmMemoryRegion code_slot{};
    code_slot.slot = 0u;
    code_slot.perms_rwx = kEptPermRx;
    code_slot.mem_type = EptMemType::WriteBack;
    code_slot.is_mmio = false;
    code_slot.guest_phys_addr = kGuestCodeGpa;
    code_slot.memory_size = 2u * kEptPageSize4K;
    if (g_vmm.SetUserMemoryRegion(vm_h, code_slot) != VmmStatus::Ok)
    {
        (void)g_vmm.DestroyVm(vm_h);
        return;
    }

    // Slot 1: 4 KiB RW data/stack window at 0x4000.
    VmmMemoryRegion data_slot{};
    data_slot.slot = 1u;
    data_slot.perms_rwx = kEptPermRw;
    data_slot.mem_type = EptMemType::WriteBack;
    data_slot.is_mmio = false;
    data_slot.guest_phys_addr = kGuestDataGpa;
    data_slot.memory_size = kEptPageSize4K;
    (void)g_vmm.SetUserMemoryRegion(vm_h, data_slot);

    // Slot 2: 4 KiB unmapped MMIO window at 0xFEC00000.
    VmmMemoryRegion mmio_slot{};
    mmio_slot.slot = 2u;
    mmio_slot.perms_rwx = kEptPermNone;
    mmio_slot.mem_type = EptMemType::Uncacheable;
    mmio_slot.is_mmio = true;
    mmio_slot.guest_phys_addr = kGuestMmioGpa;
    mmio_slot.memory_size = kEptPageSize4K;
    (void)g_vmm.SetUserMemoryRegion(vm_h, mmio_slot);

    const usize code_len = (len > (2u * kEptPageSize)) ? (2u * kEptPageSize) : len;
    if (code_len > 0u)
    {
        if (g_vmm.LoadFlatGuestBinary(vm_h, kGuestCodeGpa, buf, code_len) != VmmStatus::Ok)
        {
            (void)g_vmm.DestroyVm(vm_h);
            return;
        }
    }

    VmmRegs regs{};
    if (g_vmm.GetRegs(vcpu_h, &regs) == VmmStatus::Ok)
    {
        regs.rip = kGuestCodeGpa;
        regs.rsp = kGuestDataGpa + 0x0F00ULL;
        regs.rbx = kGuestDataGpa;
        regs.rdi = kGuestMmioGpa;
        regs.rdx = 0x3F8ULL;
        if (len >= 4u)
        {
            regs.rax = static_cast<u64>(ReadLe32(buf));
        }
        (void)g_vmm.SetRegs(vcpu_h, regs);
    }

    // Bounded VM-exit dispatch loop (max 8 exits, 32 steps each).
    for (u32 iter = 0u; iter < 8u; ++iter)
    {
        VmmExitInfo exit_info{};
        const VmmStatus run_st = g_vmm.RunVcpu(vcpu_h, 32u, &exit_info);
        if (run_st != VmmStatus::Ok)
        {
            break;
        }
        if (exit_info.reason == VmmExitReason::IoIn)
        {
            const u32 in_val = (iter < len) ? static_cast<u32>(buf[iter]) : 0x5Au;
            if (g_vmm.CompleteIoIn(vcpu_h, in_val) != VmmStatus::Ok)
            {
                break;
            }
        }
        else if (exit_info.reason == VmmExitReason::MmioRead)
        {
            const u64 mmio_val = 0x1122334455667788ULL ^ static_cast<u64>(iter);
            if (g_vmm.CompleteMmioRead(vcpu_h, mmio_val) != VmmStatus::Ok)
            {
                break;
            }
        }
        else if (exit_info.reason == VmmExitReason::IoOut || exit_info.reason == VmmExitReason::MmioWrite ||
                 exit_info.reason == VmmExitReason::Cpuid)
        {
            continue;
        }
        else
        {
            break;
        }
    }

    (void)g_vmm.ReadGuestMemory(vm_h, kGuestDataGpa, g_read_buf, 64u);
    (void)g_vmm.DestroyVm(vm_h);
}

void FuzzModeMemRegionsAndLifecycle(const u8* buf, usize len) noexcept
{
    g_vmm.Reset();

    u32 vm_handles[kVmmMaxVms] = {};
    u32 vcpu_handles[kVmmMaxVms] = {};
    u32 stale_vm = kVmmInvalidHandle;

    usize off = 0u;
    for (u32 step = 0u; step < 24u && (off + 12u) <= len; ++step)
    {
        const u8 op = static_cast<u8>(buf[off + 0u] & 0x07u);
        const u8 vm_idx = static_cast<u8>(buf[off + 1u] % kVmmMaxVms);
        const u8 slot_idx = static_cast<u8>(buf[off + 2u] & 0x0Fu);
        const u8 perms = static_cast<u8>(buf[off + 3u] & 0x0Fu);
        const u32 arg_a = ReadLe32(buf + off + 4u);
        const u32 arg_b = ReadLe32(buf + off + 8u);
        off += 12u;

        switch (op)
        {
        case 0u:
        {
            const auto bk = static_cast<VmmBackendKind>(arg_a % 3u);
            u32 h = kVmmInvalidHandle;
            if (g_vmm.CreateVm(bk, &h) == VmmStatus::Ok)
            {
                vm_handles[vm_idx] = h;
            }
            break;
        }
        case 1u:
        {
            u32 vh = kVmmInvalidHandle;
            if (g_vmm.CreateVcpu(vm_handles[vm_idx], &vh) == VmmStatus::Ok)
            {
                vcpu_handles[vm_idx] = vh;
            }
            break;
        }
        case 2u:
        {
            VmmMemoryRegion reg{};
            reg.slot = slot_idx;
            reg.perms_rwx = perms;
            reg.mem_type = DecodeMemType(static_cast<u8>(arg_a & 0xFFu));
            reg.is_mmio = (arg_a & 0x100u) != 0u;
            // Mix aligned, misaligned, and extreme GPAs/sizes without causing huge page loops.
            const bool aligned = (arg_a & 0x200u) != 0u;
            reg.guest_phys_addr = aligned ? (static_cast<u64>(arg_b & 0xFFFFu) << 12u) : static_cast<u64>(arg_b);
            if ((arg_a & 0x400u) != 0u)
            {
                reg.guest_phys_addr |= (1ULL << 47u); // out-of-range GPA
            }
            const u32 pages = (arg_a >> 12u) & 0x0Fu;
            reg.memory_size = aligned ? (static_cast<u64>(pages) * kEptPageSize4K) : static_cast<u64>(arg_a & 0x1FFFu);
            (void)g_vmm.SetUserMemoryRegion(vm_handles[vm_idx], reg);
            break;
        }
        case 3u:
        {
            const u64 gpa = static_cast<u64>(arg_b & 0xFFFFu) << 12u;
            const usize take = ((arg_a & 0x7Fu) < sizeof(g_read_buf)) ? static_cast<usize>(arg_a & 0x7Fu) : 64u;
            (void)g_vmm.LoadFlatGuestBinary(vm_handles[vm_idx], gpa, g_read_buf, take);
            (void)g_vmm.ReadGuestMemory(vm_handles[vm_idx], gpa, g_read_buf, take);
            break;
        }
        case 4u:
        {
            u64 hpa = 0ULL;
            u64 fault_bits = 0ULL;
            (void)g_vmm.TranslateGuestAddress(vm_handles[vm_idx], static_cast<u64>(arg_b), perms, &hpa, &fault_bits);
            break;
        }
        case 5u:
        {
            stale_vm = vm_handles[vm_idx];
            (void)g_vmm.DestroyVm(stale_vm);
            vm_handles[vm_idx] = kVmmInvalidHandle;
            break;
        }
        case 6u:
        {
            // Probe stale ABA handle rejection.
            VmmBackendKind bk = VmmBackendKind::IntelVmx;
            (void)g_vmm.GetVmBackend(stale_vm, &bk);
            VmmExitInfo exit_info{};
            (void)g_vmm.RunVcpu(vcpu_handles[vm_idx], 4u, &exit_info);
            break;
        }
        default:
        {
            (void)g_vmm.ActiveVmCount();
            (void)g_vmm.EptPoolUsedPages();
            (void)g_vmm.EptPoolFreePages();
            break;
        }
        }
    }
}

void FuzzModeRegsAndSregs(const u8* buf, usize len) noexcept
{
    if (len < 64u)
    {
        return;
    }
    g_vmm.Reset();

    const VmmBackendKind backends[2] = {VmmBackendKind::IntelVmx, VmmBackendKind::AmdSvm};
    for (u32 bi = 0u; bi < 2u; ++bi)
    {
        u32 vm_h = kVmmInvalidHandle;
        u32 vcpu_h = kVmmInvalidHandle;
        if (g_vmm.CreateVm(backends[bi], &vm_h) != VmmStatus::Ok || g_vmm.CreateVcpu(vm_h, &vcpu_h) != VmmStatus::Ok)
        {
            continue;
        }

        VmmRegs regs{};
        (void)g_vmm.GetRegs(vcpu_h, &regs);
        regs.rip = ReadLe64(buf + 0u);
        regs.rsp = ReadLe64(buf + 8u);
        regs.rflags = ReadLe64(buf + 16u);
        regs.rax = ReadLe64(buf + 24u);
        (void)g_vmm.SetRegs(vcpu_h, regs);

        VmmSregs sregs{};
        (void)g_vmm.GetSregs(vcpu_h, &sregs);
        sregs.cr0 = ReadLe64(buf + 32u);
        sregs.cr3 = ReadLe64(buf + 40u);
        sregs.cr4 = ReadLe64(buf + 48u);
        sregs.efer = ReadLe64(buf + 56u);
        if (len >= 84u)
        {
            sregs.gdtr.base = ReadLe64(buf + 64u);
            sregs.idtr.base = ReadLe64(buf + 72u);
            sregs.cs.access_rights = ReadLe32(buf + 80u);
        }
        (void)g_vmm.SetSregs(vcpu_h, sregs);

        VmcsValidationError vmcs_err = VmcsValidationError::Ok;
        VmcbValidationError vmcb_err = VmcbValidationError::Ok;
        (void)g_vmm.GetLastVmcsError(vcpu_h, &vmcs_err);
        (void)g_vmm.GetLastVmcbError(vcpu_h, &vmcb_err);
        (void)g_vmm.DestroyVm(vm_h);
    }
}

void FuzzModeVmcsAndVmxExit(const u8* buf, usize len) noexcept
{
    if (len < 16u)
    {
        return;
    }
    const u32 req1 = ReadLe32(buf + 0u);
    const u32 req0 = ReadLe32(buf + 4u);
    const u64 cap_msr = ReadLe64(buf + 8u);
    u32 adj_ctls = 0u;
    (void)AdjustVmxControls(req1, req0, cap_msr, &adj_ctls);

    if (len >= 40u)
    {
        const u32 exit_reason = ReadLe32(buf + 16u);
        const u64 exit_qual = ReadLe64(buf + 20u);
        const u64 gpa = ReadLe64(buf + 28u);
        const u32 ilen = ReadLe32(buf + 36u);
        (void)DecodeVmxExit(exit_reason, exit_qual, gpa, ilen);
    }

    if (len >= 118u)
    {
        VmcsShadowState vmcs{};
        vmcs.cpu_based_ctls = ReadLe32(buf + 40u);
        vmcs.secondary_cpu_based_ctls = ReadLe32(buf + 44u);
        vmcs.vm_entry_ctls = ReadLe32(buf + 48u);
        vmcs.vpid = ReadLe16(buf + 52u);
        vmcs.guest_cs_access_rights = ReadLe32(buf + 54u);
        vmcs.ept_pointer = ReadLe64(buf + 58u);
        vmcs.guest_cr0 = ReadLe64(buf + 66u);
        vmcs.guest_cr3 = ReadLe64(buf + 74u);
        vmcs.guest_cr4 = ReadLe64(buf + 82u);
        vmcs.guest_efer = ReadLe64(buf + 90u);
        vmcs.guest_rip = ReadLe64(buf + 98u);
        vmcs.guest_rsp = ReadLe64(buf + 106u);
        vmcs.guest_rflags = static_cast<u64>(ReadLe32(buf + 114u));
        vmcs.guest_gdtr_base = vmcs.guest_rip;
        vmcs.guest_idtr_base = vmcs.guest_rsp;
        (void)ValidateVmcsEntry(vmcs);
        (void)IsCanonicalAddress(vmcs.guest_rip);
    }
}

void FuzzModeVmcbAndSvmExit(const u8* buf, usize len) noexcept
{
    if (len < 24u)
    {
        return;
    }
    const u64 exit_code = ReadLe64(buf + 0u);
    const u64 info1 = ReadLe64(buf + 8u);
    const u64 info2 = ReadLe64(buf + 16u);
    (void)DecodeSvmExit(exit_code, info1, info2);

    std::memset(&g_vmcb, 0, sizeof(g_vmcb));
    if (len >= 112u)
    {
        g_vmcb.control.intercept_misc1 = ReadLe32(buf + 24u);
        g_vmcb.control.intercept_misc2 = ReadLe32(buf + 28u);
        g_vmcb.control.guest_asid = ReadLe32(buf + 32u);
        g_vmcb.control.iopm_base_pa = ReadLe64(buf + 36u);
        g_vmcb.control.msrpm_base_pa = ReadLe64(buf + 44u);
        g_vmcb.control.np_enable = ReadLe64(buf + 52u);
        g_vmcb.control.n_cr3 = ReadLe64(buf + 60u);
        g_vmcb.save.efer = ReadLe64(buf + 68u);
        g_vmcb.save.cr0 = ReadLe64(buf + 76u);
        g_vmcb.save.cr3 = ReadLe64(buf + 84u);
        g_vmcb.save.cr4 = ReadLe64(buf + 92u);
        g_vmcb.save.rip = ReadLe64(buf + 100u);
        g_vmcb.save.rsp = static_cast<u64>(ReadLe32(buf + 108u));
        g_vmcb.save.gdtr.base = g_vmcb.save.rip;
        g_vmcb.save.idtr.base = g_vmcb.save.rsp;

        const u32 max_asid = (len >= 114u) ? static_cast<u32>(ReadLe16(buf + 112u)) : 0u;
        const u8 phys_bits = (len >= 115u) ? static_cast<u8>((buf[114u] % 32u) + 32u) : 48u;
        (void)VmcbValidateControl(g_vmcb.control, max_asid, phys_bits);
        (void)VmcbValidateState(g_vmcb.save);
        (void)VmcbValidate(g_vmcb, max_asid, phys_bits);
    }
}

void FuzzModeEptNptMapper(const u8* buf, usize len) noexcept
{
    if (len < 2u)
    {
        return;
    }
    const GuestPagingMode mode = ((buf[0] & 1u) != 0u) ? GuestPagingMode::AmdNpt : GuestPagingMode::IntelEpt;
    const bool enable_ad = (buf[0] & 2u) != 0u;
    const bool enforce_wx = (buf[0] & 4u) != 0u;

    g_ept_pool.Reset(kDefaultEptPoolBaseHpa);
    EptNptMapper mapper{};
    if (mapper.Init(&g_ept_pool, mode, enable_ad, enforce_wx) != EptStatus::Ok)
    {
        return;
    }

    (void)ValidateEptPointer(mapper.EptPointer(), 48u);
    (void)ValidateNptCr3(mapper.NptCr3(), 48u);

    usize off = 2u;
    for (u32 step = 0u; step < 24u && (off + 12u) <= len; ++step)
    {
        const u8 op = static_cast<u8>(buf[off + 0u] & 0x07u);
        const u8 perms = static_cast<u8>(buf[off + 1u] & 0x07u);
        const EptMemType mt = DecodeMemType(buf[off + 2u]);
        const u8 flags = buf[off + 3u];
        const u32 raw_gpa = ReadLe32(buf + off + 4u);
        const u32 raw_hpa = ReadLe32(buf + off + 8u);
        off += 12u;

        // Keep most addresses 4 KiB / 2 MiB aligned so deep table paths get hit,
        // while still permitting misaligned/out-of-range inputs when flags bit 0 is clear.
        const u64 gpa = ((flags & 1u) != 0u) ? (static_cast<u64>(raw_gpa & 0x1FFu) << 12u)
                                             : (((flags & 2u) != 0u) ? (static_cast<u64>(raw_gpa & 0x1Fu) << 21u)
                                                                     : static_cast<u64>(raw_gpa));
        const u64 hpa = ((flags & 4u) != 0u) ? (0x00200000ULL + (static_cast<u64>(raw_hpa & 0x1FFu) << 12u))
                                             : (static_cast<u64>(raw_hpa & 0x1Fu) << 21u);

        switch (op)
        {
        case 0u:
            (void)mapper.MapPage4K(gpa, hpa, perms, mt);
            break;
        case 1u:
            (void)mapper.MapPage2M(gpa, hpa, perms, mt);
            break;
        case 2u:
            (void)mapper.UnmapPage4K(gpa);
            break;
        case 3u:
            (void)mapper.UnmapPage2M(gpa);
            break;
        case 4u:
        {
            u64 out_hpa = 0ULL;
            u64 fault_bits = 0ULL;
            (void)mapper.TranslateGpa(gpa, perms, &out_hpa, &fault_bits);
            break;
        }
        case 5u:
        {
            bool acc = false;
            bool dirty = false;
            bool is_large = false;
            (void)mapper.QueryLeafAdBits(gpa, &acc, &dirty, &is_large);
            break;
        }
        case 6u:
        {
            const u64 eptp = MakeEptPointer(hpa, mt, enable_ad);
            (void)ValidateEptPointer(eptp, 48u);
            const u64 ncr3 = MakeNptCr3(hpa, (flags & 1u) != 0u, (flags & 2u) != 0u);
            (void)ValidateNptCr3(ncr3, 48u);
            break;
        }
        default:
            mapper.InvalidateAll();
            break;
        }
    }

    mapper.Reset();
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size == 0u || size > kFuzzMaxInputBytes)
    {
        return 0;
    }

    const u8 mode = static_cast<u8>(data[0] & 0x07u);
    const u8* const buf = reinterpret_cast<const u8*>(data + 1u);
    const usize len = static_cast<usize>(size - 1u);

    switch (mode)
    {
    case 0u:
        FuzzFlatGuestExecution(VmmBackendKind::IntelVmx, buf, len);
        break;
    case 1u:
        FuzzFlatGuestExecution(VmmBackendKind::AmdSvm, buf, len);
        break;
    case 2u:
        FuzzModeMemRegionsAndLifecycle(buf, len);
        break;
    case 3u:
        FuzzModeRegsAndSregs(buf, len);
        break;
    case 4u:
        FuzzModeVmcsAndVmxExit(buf, len);
        break;
    case 5u:
        FuzzModeVmcbAndSvmExit(buf, len);
        break;
    case 6u:
        FuzzModeEptNptMapper(buf, len);
        break;
    default:
        FuzzFlatGuestExecution(VmmBackendKind::IntelVmx, buf, len);
        FuzzFlatGuestExecution(VmmBackendKind::AmdSvm, buf, len);
        break;
    }

    return 0;
}
