#include "virt/vmm_device.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"

namespace duetos::virt
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define DUETOS_VMM_NOINLINE __declspec(noinline)
#else
#define DUETOS_VMM_NOINLINE __attribute__((noinline))
#endif

// Generation-tagged handle layout (u32):
//   [31:30] kind (1 = VM, 2 = vCPU, 0 = invalid)
//   [29:8]  22-bit non-zero monotonic generation (ABA guard)
//   [7:4]   4-bit VM index (0..kVmmMaxVms-1)
//   [3:0]   4-bit vCPU index (0..kVmmMaxVcpusPerVm-1; 0 for VM handles)
inline constexpr u32 kHandleKindShift = 30u;
inline constexpr u32 kHandleKindMask = 0x3u;
inline constexpr u32 kHandleKindVm = 1u;
inline constexpr u32 kHandleKindVcpu = 2u;
inline constexpr u32 kHandleGenShift = 8u;
inline constexpr u32 kHandleGenMask = 0x3FFFFFu;
inline constexpr u32 kHandleVmShift = 4u;
inline constexpr u32 kHandleVmMask = 0xFu;
inline constexpr u32 kHandleVcpuMask = 0xFu;

// Disjoint synthetic HPA ranges for guest RAM slots and SVM IOPM pages.
inline constexpr u64 kVmmSyntheticHpaBase = 0x10000000ULL;
inline constexpr u64 kVmmVmHpaStride = 0x10000000ULL;
inline constexpr u64 kVmmSlotHpaStride = 0x02000000ULL; // 32 MiB max per slot
inline constexpr u64 kVmmSyntheticIopmBase = 0x00800000ULL;
inline constexpr u64 kVmmSyntheticIopmStride = 0x00004000ULL;
inline constexpr u64 kPhysAddr48UpperMask = ~((1ULL << 48u) - 1ULL);

inline u32 NextGeneration(u32 current_gen)
{
    const u32 next = (current_gen + 1u) & kHandleGenMask;
    return (next == 0u) ? 1u : next;
}

inline u32 EncodeVmHandle(u32 vm_idx, u32 generation)
{
    return (kHandleKindVm << kHandleKindShift) | ((generation & kHandleGenMask) << kHandleGenShift) |
           ((vm_idx & kHandleVmMask) << kHandleVmShift);
}

inline u32 EncodeVcpuHandle(u32 vm_idx, u32 vcpu_idx, u32 generation)
{
    return (kHandleKindVcpu << kHandleKindShift) | ((generation & kHandleGenMask) << kHandleGenShift) |
           ((vm_idx & kHandleVmMask) << kHandleVmShift) | (vcpu_idx & kHandleVcpuMask);
}

inline void ZeroMemory(void* ptr, usize len)
{
    auto* bytes = static_cast<u8*>(ptr);
    for (usize i = 0u; i < len; ++i)
    {
        bytes[i] = 0u;
    }
}

// Overlap-safe byte move (memmove semantics). A reconfigured built-in RAM
// slot may be reallocated over a range that overlaps its old pages.
inline void MoveMemory(void* dst, const void* src, usize len)
{
    auto* d = static_cast<u8*>(dst);
    const auto* s = static_cast<const u8*>(src);
    if (d == s || len == 0u)
    {
        return;
    }
    if (d < s)
    {
        for (usize i = 0u; i < len; ++i)
        {
            d[i] = s[i];
        }
    }
    else
    {
        for (usize i = len; i > 0u; --i)
        {
            d[i - 1u] = s[i - 1u];
        }
    }
}

inline u32 MakePageBitRangeMask(u16 start_page, u16 page_count)
{
    u32 mask = 0u;
    for (u16 i = 0u; i < page_count; ++i)
    {
        mask |= (1u << static_cast<u32>(start_page + i));
    }
    return mask;
}

inline bool FindContiguousFreePages(u32 bitmap, u16 page_count, u16* out_start_page)
{
    if (out_start_page == nullptr || page_count == 0u || page_count > static_cast<u16>(kVmmGuestRamPages))
    {
        return false;
    }
    const u16 max_start = static_cast<u16>(kVmmGuestRamPages - page_count);
    for (u16 start = 0u; start <= max_start; ++start)
    {
        const u32 mask = MakePageBitRangeMask(start, page_count);
        if ((bitmap & mask) == 0u)
        {
            *out_start_page = start;
            return true;
        }
    }
    return false;
}

inline u64 SignExtend8(u8 value)
{
    return ((value & 0x80u) != 0u) ? (0xFFFFFFFFFFFFFF00ULL | static_cast<u64>(value)) : static_cast<u64>(value);
}

inline u64 SignExtend32(u32 value)
{
    return ((value & 0x80000000u) != 0u) ? (0xFFFFFFFF00000000ULL | static_cast<u64>(value)) : static_cast<u64>(value);
}

inline u64 GetGpr(const VmmRegs& regs, u8 idx)
{
    switch (idx & 0x0Fu)
    {
    case 0u:
        return regs.rax;
    case 1u:
        return regs.rcx;
    case 2u:
        return regs.rdx;
    case 3u:
        return regs.rbx;
    case 4u:
        return regs.rsp;
    case 5u:
        return regs.rbp;
    case 6u:
        return regs.rsi;
    case 7u:
        return regs.rdi;
    case 8u:
        return regs.r8;
    case 9u:
        return regs.r9;
    case 10u:
        return regs.r10;
    case 11u:
        return regs.r11;
    case 12u:
        return regs.r12;
    case 13u:
        return regs.r13;
    case 14u:
        return regs.r14;
    case 15u:
        return regs.r15;
    default:
        return 0ULL;
    }
}

inline void SetGpr(VmmRegs& regs, u8 idx, u64 value)
{
    switch (idx & 0x0Fu)
    {
    case 0u:
        regs.rax = value;
        break;
    case 1u:
        regs.rcx = value;
        break;
    case 2u:
        regs.rdx = value;
        break;
    case 3u:
        regs.rbx = value;
        break;
    case 4u:
        regs.rsp = value;
        break;
    case 5u:
        regs.rbp = value;
        break;
    case 6u:
        regs.rsi = value;
        break;
    case 7u:
        regs.rdi = value;
        break;
    case 8u:
        regs.r8 = value;
        break;
    case 9u:
        regs.r9 = value;
        break;
    case 10u:
        regs.r10 = value;
        break;
    case 11u:
        regs.r11 = value;
        break;
    case 12u:
        regs.r12 = value;
        break;
    case 13u:
        regs.r13 = value;
        break;
    case 14u:
        regs.r14 = value;
        break;
    case 15u:
        regs.r15 = value;
        break;
    default:
        break;
    }
}

inline u64 ReadRegSized(const VmmRegs& regs, u8 reg_idx, u8 width, bool has_rex)
{
    if (width == 1u)
    {
        if (!has_rex && reg_idx >= 4u && reg_idx <= 7u)
        {
            const u64 full = GetGpr(regs, static_cast<u8>(reg_idx - 4u));
            return (full >> 8u) & 0xFFULL;
        }
        return GetGpr(regs, reg_idx) & 0xFFULL;
    }
    if (width == 2u)
    {
        return GetGpr(regs, reg_idx) & 0xFFFFULL;
    }
    if (width == 4u)
    {
        return GetGpr(regs, reg_idx) & 0xFFFFFFFFULL;
    }
    return GetGpr(regs, reg_idx);
}

inline void WriteRegSized(VmmRegs& regs, u8 reg_idx, u8 width, bool has_rex, u64 value)
{
    if (width == 1u)
    {
        if (!has_rex && reg_idx >= 4u && reg_idx <= 7u)
        {
            const u8 base_idx = static_cast<u8>(reg_idx - 4u);
            const u64 cur = GetGpr(regs, base_idx);
            SetGpr(regs, base_idx, (cur & ~0xFF00ULL) | ((value & 0xFFULL) << 8u));
            return;
        }
        const u64 cur = GetGpr(regs, reg_idx);
        SetGpr(regs, reg_idx, (cur & ~0xFFULL) | (value & 0xFFULL));
        return;
    }
    if (width == 2u)
    {
        const u64 cur = GetGpr(regs, reg_idx);
        SetGpr(regs, reg_idx, (cur & ~0xFFFFULL) | (value & 0xFFFFULL));
        return;
    }
    if (width == 4u)
    {
        // x86-64 architectural rule: 32-bit GPR writes zero-extend to 64 bits.
        SetGpr(regs, reg_idx, value & 0xFFFFFFFFULL);
        return;
    }
    SetGpr(regs, reg_idx, value);
}

inline VmmStatus MapEptStatus(EptStatus st)
{
    switch (st)
    {
    case EptStatus::Ok:
        return VmmStatus::Ok;
    case EptStatus::Misaligned:
        return VmmStatus::Misaligned;
    case EptStatus::OutOfRange:
        return VmmStatus::OutOfRange;
    case EptStatus::WxViolation:
        return VmmStatus::WxViolation;
    case EptStatus::InvalidPerms:
        return VmmStatus::InvalidPerms;
    case EptStatus::OutOfMemory:
        return VmmStatus::OutOfMemory;
    case EptStatus::NotPresent:
        return VmmStatus::NotMapped;
    case EptStatus::InvalidArg:
    case EptStatus::InvalidMemType:
        return VmmStatus::InvalidArg;
    case EptStatus::NotInitialized:
    case EptStatus::AlreadyMapped:
    case EptStatus::PermissionDenied:
    case EptStatus::CorruptTable:
        return VmmStatus::InternalError;
    }
    return VmmStatus::InternalError;
}

inline bool ValidateSvmExtraState(const VmmRegs& regs, const VmmSregs& sregs)
{
    if ((regs.rflags & kRflagsFixed1) == 0ULL || (regs.rflags & kRflagsReservedZeroMask) != 0ULL)
    {
        return false;
    }
    if ((sregs.cr3 & kPhysAddr48UpperMask) != 0ULL)
    {
        return false;
    }
    if ((sregs.efer & kEferLma) != 0ULL && (sregs.cs.access_rights & kSegArLongModeBit) != 0u &&
        (sregs.cs.access_rights & kSegArDefaultOpBit) != 0u)
    {
        return false;
    }
    return true;
}

inline u64 BuildFallbackFaultBits(VmmBackendKind backend, u8 access_rwx, bool present)
{
    if (backend == VmmBackendKind::IntelVmx)
    {
        u64 bits = kEptFaultGlaValid | kEptFaultGpaTranslation;
        if ((access_rwx & kEptPermRead) != 0u)
        {
            bits |= kEptFaultRead;
        }
        if ((access_rwx & kEptPermWrite) != 0u)
        {
            bits |= kEptFaultWrite;
        }
        if ((access_rwx & kEptPermExec) != 0u)
        {
            bits |= kEptFaultExec;
        }
        if (present)
        {
            bits |= kEptFaultEntryRead;
        }
        return bits;
    }
    u64 bits = kNptFaultUser | kNptFaultFinal;
    if (present)
    {
        bits |= kNptFaultPresent;
    }
    if ((access_rwx & kEptPermWrite) != 0u)
    {
        bits |= kNptFaultWrite;
    }
    if ((access_rwx & kEptPermExec) != 0u)
    {
        bits |= kNptFaultExec;
    }
    return bits;
}

// ---------------------------------------------------------------------------
// Self-test BSS backing and helpers (stack frames kept strictly < 512 B)
// ---------------------------------------------------------------------------

VmmManager g_selftest_vmm{};

void EmitSelfTestFail(const char* detail)
{
    arch::SerialWrite("[vmm-device-selftest] FAIL (");
    arch::SerialWrite(detail);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x210Cu);
}

DUETOS_VMM_NOINLINE bool SelfTestIntelVmxLifecycleAndBoot()
{
    // Flat guest binary at GPA 0x1000:
    //   MOV AL, 'O'        ; B0 4F
    //   OUT 0xE9, AL       ; E6 E9
    //   MOV AL, 'K'        ; B0 4B
    //   OUT 0xE9, AL       ; E6 E9
    //   MOV AL, '\n'       ; B0 0A
    //   OUT 0xE9, AL       ; E6 E9
    //   MOV EDI, 0xFEE00020; BF 20 00 E0 FE
    //   MOV EAX, 0x12345678; B8 78 56 34 12
    //   MOV [RDI], EAX     ; 89 07          (MMIO write)
    //   HLT                ; F4
    //   MOV EDI, 0x1000    ; BF 00 10 00 00 (RX code page)
    //   MOV [RDI], EAX     ; 89 07          (EPT write violation!)
    static constexpr u8 kVmxGuest[] = {
        0xB0u, 0x4Fu, 0xE6u, 0xE9u, 0xB0u, 0x4Bu, 0xE6u, 0xE9u, 0xB0u, 0x0Au, 0xE6u, 0xE9u, 0xBFu, 0x20u, 0x00u, 0xE0u,
        0xFEu, 0xB8u, 0x78u, 0x56u, 0x34u, 0x12u, 0x89u, 0x07u, 0xF4u, 0xBFu, 0x00u, 0x10u, 0x00u, 0x00u, 0x89u, 0x07u,
    };

    u32 vm_handle = kVmmInvalidHandle;
    if (g_selftest_vmm.CreateVm(VmmBackendKind::IntelVmx, &vm_handle) != VmmStatus::Ok)
    {
        return false;
    }

    // W^X rejection check.
    VmmMemoryRegion bad_wx{};
    bad_wx.slot = 0u;
    bad_wx.guest_phys_addr = 0x1000ULL;
    bad_wx.memory_size = kEptPageSize4K;
    bad_wx.perms_rwx = kEptPermRwx;
    if (g_selftest_vmm.SetUserMemoryRegion(vm_handle, bad_wx) != VmmStatus::WxViolation)
    {
        return false;
    }

    // Valid RX code slot + RW data slot.
    VmmMemoryRegion code_slot{};
    code_slot.slot = 0u;
    code_slot.guest_phys_addr = 0x1000ULL;
    code_slot.memory_size = kEptPageSize4K;
    code_slot.perms_rwx = kEptPermRx;
    if (g_selftest_vmm.SetUserMemoryRegion(vm_handle, code_slot) != VmmStatus::Ok)
    {
        return false;
    }

    // Overlap rejection check.
    VmmMemoryRegion overlap_slot{};
    overlap_slot.slot = 1u;
    overlap_slot.guest_phys_addr = 0x1000ULL;
    overlap_slot.memory_size = kEptPageSize4K;
    overlap_slot.perms_rwx = kEptPermRw;
    if (g_selftest_vmm.SetUserMemoryRegion(vm_handle, overlap_slot) != VmmStatus::Overlap)
    {
        return false;
    }

    VmmMemoryRegion data_slot{};
    data_slot.slot = 1u;
    data_slot.guest_phys_addr = 0x2000ULL;
    data_slot.memory_size = kEptPageSize4K;
    data_slot.perms_rwx = kEptPermRw;
    if (g_selftest_vmm.SetUserMemoryRegion(vm_handle, data_slot) != VmmStatus::Ok)
    {
        return false;
    }

    if (g_selftest_vmm.LoadFlatGuestBinary(vm_handle, 0x1000ULL, kVmxGuest, sizeof(kVmxGuest)) != VmmStatus::Ok)
    {
        return false;
    }

    u32 vcpu_handle = kVmmInvalidHandle;
    if (g_selftest_vmm.CreateVcpu(vm_handle, &vcpu_handle) != VmmStatus::Ok)
    {
        return false;
    }

    // Reject non-canonical RIP and invalid CR0.
    VmmRegs regs{};
    if (g_selftest_vmm.GetRegs(vcpu_handle, &regs) != VmmStatus::Ok)
    {
        return false;
    }
    regs.rip = 0x0001800000000000ULL;
    if (g_selftest_vmm.SetRegs(vcpu_handle, regs) != VmmStatus::InvalidState)
    {
        return false;
    }

    VmmSregs sregs{};
    if (g_selftest_vmm.GetSregs(vcpu_handle, &sregs) != VmmStatus::Ok)
    {
        return false;
    }
    sregs.cr0 = kCr0Pg; // PG without PE
    if (g_selftest_vmm.SetSregs(vcpu_handle, sregs) != VmmStatus::InvalidState)
    {
        return false;
    }

    // Boot guest: expect "OK\n" on port 0xE9 -> MMIO write -> HLT -> EPT write fault.
    char captured[4] = {};
    u32 captured_len = 0u;
    bool saw_mmio = false;
    bool saw_hlt = false;
    bool saw_ept_fault = false;

    for (u32 iter = 0u; iter < 12u; ++iter)
    {
        VmmExitInfo exit_info{};
        if (g_selftest_vmm.RunVcpu(vcpu_handle, 32u, &exit_info) != VmmStatus::Ok)
        {
            return false;
        }
        if (exit_info.reason == VmmExitReason::IoOut && exit_info.io.port == 0xE9u && exit_info.io.access_bytes == 1u)
        {
            if (captured_len < 3u)
            {
                captured[captured_len++] = static_cast<char>(exit_info.io.data & 0xFFu);
            }
        }
        else if (exit_info.reason == VmmExitReason::MmioWrite && exit_info.mmio.gpa == 0xFEE00020ULL &&
                 exit_info.mmio.access_bytes == 4u && exit_info.mmio.data == 0x12345678ULL)
        {
            saw_mmio = true;
        }
        else if (exit_info.reason == VmmExitReason::Hlt)
        {
            saw_hlt = true;
        }
        else if (exit_info.reason == VmmExitReason::EptViolation && exit_info.ept.gpa == 0x1000ULL &&
                 exit_info.ept.write && exit_info.ept.present && exit_info.vmx_exit.kind == VmxExitKind::EptViolation)
        {
            saw_ept_fault = true;
            break;
        }
        else
        {
            return false;
        }
    }

    if (captured_len != 3u || captured[0] != 'O' || captured[1] != 'K' || captured[2] != '\n' || !saw_mmio ||
        !saw_hlt || !saw_ept_fault)
    {
        return false;
    }

    // Destroy VM and verify ABA rejection after slot reuse.
    if (g_selftest_vmm.DestroyVm(vm_handle) != VmmStatus::Ok)
    {
        return false;
    }
    u32 vm_reused = kVmmInvalidHandle;
    if (g_selftest_vmm.CreateVm(VmmBackendKind::IntelVmx, &vm_reused) != VmmStatus::Ok)
    {
        return false;
    }
    if (vm_reused == vm_handle)
    {
        return false;
    }
    if (g_selftest_vmm.GetRegs(vcpu_handle, &regs) != VmmStatus::InvalidHandle)
    {
        return false;
    }
    if (g_selftest_vmm.DestroyVm(vm_handle) != VmmStatus::InvalidHandle)
    {
        return false;
    }
    if (g_selftest_vmm.DestroyVm(vm_reused) != VmmStatus::Ok)
    {
        return false;
    }
    return g_selftest_vmm.EptPoolUsedPages() == 0u;
}

DUETOS_VMM_NOINLINE bool SelfTestAmdSvmGuestAndNpt()
{
    // Flat guest binary at GPA 0x1000:
    //   MOV DX, 0x03F8     ; 66 BA F8 03
    //   MOV AL, 'S'        ; B0 53
    //   OUT DX, AL         ; EE
    //   MOV EAX, 0x40000000; B8 00 00 00 40
    //   CPUID              ; 0F A2
    //   HLT                ; F4
    static constexpr u8 kSvmGuest[] = {
        0x66u, 0xBAu, 0xF8u, 0x03u, 0xB0u, 0x53u, 0xEEu, 0xB8u, 0x00u, 0x00u, 0x00u, 0x40u, 0x0Fu, 0xA2u, 0xF4u,
    };

    u32 vm_handle = kVmmInvalidHandle;
    if (g_selftest_vmm.CreateVm(VmmBackendKind::AmdSvm, &vm_handle) != VmmStatus::Ok)
    {
        return false;
    }

    VmmMemoryRegion code_slot{};
    code_slot.slot = 0u;
    code_slot.guest_phys_addr = 0x1000ULL;
    code_slot.memory_size = kEptPageSize4K;
    code_slot.perms_rwx = kEptPermRx;
    if (g_selftest_vmm.SetUserMemoryRegion(vm_handle, code_slot) != VmmStatus::Ok)
    {
        return false;
    }
    if (g_selftest_vmm.LoadFlatGuestBinary(vm_handle, 0x1000ULL, kSvmGuest, sizeof(kSvmGuest)) != VmmStatus::Ok)
    {
        return false;
    }

    u32 vcpu_handle = kVmmInvalidHandle;
    if (g_selftest_vmm.CreateVcpu(vm_handle, &vcpu_handle) != VmmStatus::Ok)
    {
        return false;
    }

    // Reject EFER without SVME on AMD SVM.
    VmmSregs sregs{};
    if (g_selftest_vmm.GetSregs(vcpu_handle, &sregs) != VmmStatus::Ok)
    {
        return false;
    }
    sregs.efer &= ~kEferSvme;
    if (g_selftest_vmm.SetSregs(vcpu_handle, sregs) != VmmStatus::InvalidState)
    {
        return false;
    }

    VmmExitInfo ex{};
    if (g_selftest_vmm.RunVcpu(vcpu_handle, 16u, &ex) != VmmStatus::Ok || ex.reason != VmmExitReason::IoOut ||
        ex.io.port != 0x03F8u || ex.io.data != static_cast<u32>('S') || ex.svm_exit.kind != SvmExitKind::Ioio)
    {
        return false;
    }
    if (g_selftest_vmm.RunVcpu(vcpu_handle, 16u, &ex) != VmmStatus::Ok || ex.reason != VmmExitReason::Cpuid ||
        ex.cpuid.leaf != 0x40000000u || ex.svm_exit.kind != SvmExitKind::Cpuid)
    {
        return false;
    }
    if (g_selftest_vmm.RunVcpu(vcpu_handle, 16u, &ex) != VmmStatus::Ok || ex.reason != VmmExitReason::Hlt ||
        ex.svm_exit.kind != SvmExitKind::Hlt)
    {
        return false;
    }

    if (g_selftest_vmm.DestroyVm(vm_handle) != VmmStatus::Ok)
    {
        return false;
    }
    return g_selftest_vmm.EptPoolUsedPages() == 0u;
}

} // namespace

// ---------------------------------------------------------------------------
// VmmManager — Initialization & Handle Resolution
// ---------------------------------------------------------------------------

void VmmManager::EnsureInitialized()
{
    if (!initialized_)
    {
        Reset();
    }
}

void VmmManager::Reset()
{
    for (u32 vm_i = 0u; vm_i < kVmmMaxVms; ++vm_i)
    {
        VmState& vm = vms_[vm_i];
        vm.mapper.Reset();
        vm.active = false;
        vm.backend = VmmBackendKind::IntelVmx;
        vm.generation = 0u;
        vm.builtin_ram_bitmap = 0u;
        for (u32 slot_i = 0u; slot_i < kVmmMaxMemSlots; ++slot_i)
        {
            vm.slots[slot_i] = MemSlot{};
        }
        for (u32 cpu_i = 0u; cpu_i < kVmmMaxVcpusPerVm; ++cpu_i)
        {
            vm.vcpus[cpu_i] = VcpuState{};
            ZeroMemory(&vmcbs_[vm_i][cpu_i], sizeof(Vmcb));
        }
        ZeroMemory(vm.builtin_ram, sizeof(vm.builtin_ram));
    }
    ept_pool_.Reset(kDefaultEptPoolBaseHpa);
    initialized_ = true;
}

bool VmmManager::ResolveVm(u32 vm_handle, u32* out_vm_idx) const
{
    if (!initialized_ || vm_handle == kVmmInvalidHandle || out_vm_idx == nullptr)
    {
        return false;
    }
    const u32 kind = (vm_handle >> kHandleKindShift) & kHandleKindMask;
    const u32 gen = (vm_handle >> kHandleGenShift) & kHandleGenMask;
    const u32 vm_idx = (vm_handle >> kHandleVmShift) & kHandleVmMask;
    const u32 low_bits = vm_handle & kHandleVcpuMask;
    if (kind != kHandleKindVm || gen == 0u || vm_idx >= kVmmMaxVms || low_bits != 0u)
    {
        return false;
    }
    const VmState& vm = vms_[vm_idx];
    if (!vm.active || vm.generation != gen)
    {
        return false;
    }
    *out_vm_idx = vm_idx;
    return true;
}

bool VmmManager::ResolveVcpu(u32 vcpu_handle, u32* out_vm_idx, u32* out_vcpu_idx) const
{
    if (!initialized_ || vcpu_handle == kVmmInvalidHandle || out_vm_idx == nullptr || out_vcpu_idx == nullptr)
    {
        return false;
    }
    const u32 kind = (vcpu_handle >> kHandleKindShift) & kHandleKindMask;
    const u32 gen = (vcpu_handle >> kHandleGenShift) & kHandleGenMask;
    const u32 vm_idx = (vcpu_handle >> kHandleVmShift) & kHandleVmMask;
    const u32 vcpu_idx = vcpu_handle & kHandleVcpuMask;
    if (kind != kHandleKindVcpu || gen == 0u || vm_idx >= kVmmMaxVms || vcpu_idx >= kVmmMaxVcpusPerVm)
    {
        return false;
    }
    const VmState& vm = vms_[vm_idx];
    if (!vm.active)
    {
        return false;
    }
    const VcpuState& vcpu = vm.vcpus[vcpu_idx];
    if (!vcpu.active || vcpu.generation != gen || vcpu.vm_generation != vm.generation)
    {
        return false;
    }
    *out_vm_idx = vm_idx;
    *out_vcpu_idx = vcpu_idx;
    return true;
}

u8* VmmManager::ResolveHpaToHost(VmState& vm, u64 hpa) const
{
    for (u32 i = 0u; i < kVmmMaxMemSlots; ++i)
    {
        const MemSlot& s = vm.slots[i];
        if (!s.active || s.is_mmio || s.host_backing == nullptr)
        {
            continue;
        }
        if (hpa >= s.hpa_base && (hpa - s.hpa_base) < s.memory_size)
        {
            return s.host_backing + static_cast<usize>(hpa - s.hpa_base);
        }
    }
    return nullptr;
}

bool VmmManager::IsMmioRange(const VmState& vm, u64 gpa, usize size) const
{
    if (size == 0u || gpa >= kVmmMaxCanonicalGpa || static_cast<u64>(size) > (kVmmMaxCanonicalGpa - gpa))
    {
        return false;
    }
    const u64 end = gpa + static_cast<u64>(size);

    for (u32 i = 0u; i < kVmmMaxMemSlots; ++i)
    {
        const MemSlot& s = vm.slots[i];
        if (!s.active || !s.is_mmio)
        {
            continue;
        }
        if (gpa >= s.guest_phys_addr && end <= (s.guest_phys_addr + s.memory_size))
        {
            return true;
        }
    }

    if (gpa >= kVmmDefaultMmioBase && end <= kVmmDefaultMmioLimit)
    {
        for (u32 i = 0u; i < kVmmMaxMemSlots; ++i)
        {
            const MemSlot& s = vm.slots[i];
            if (!s.active || s.is_mmio)
            {
                continue;
            }
            const u64 slot_end = s.guest_phys_addr + s.memory_size;
            if (gpa < slot_end && s.guest_phys_addr < end)
            {
                return false;
            }
        }
        return true;
    }
    return false;
}

void VmmManager::SyncVcpuArchState(const VmState& vm, u32 vm_idx, u32 vcpu_idx)
{
    VcpuState& vcpu = vms_[vm_idx].vcpus[vcpu_idx];
    if (vm.backend == VmmBackendKind::IntelVmx)
    {
        vcpu.vmcs.ept_pointer = vm.mapper.EptPointer();
        vcpu.vmcs.guest_cr0 = vcpu.sregs.cr0;
        vcpu.vmcs.guest_cr3 = vcpu.sregs.cr3;
        vcpu.vmcs.guest_cr4 = vcpu.sregs.cr4;
        vcpu.vmcs.guest_efer = vcpu.sregs.efer;
        vcpu.vmcs.guest_rip = vcpu.regs.rip;
        vcpu.vmcs.guest_rsp = vcpu.regs.rsp;
        vcpu.vmcs.guest_rflags = vcpu.regs.rflags;
        vcpu.vmcs.guest_gdtr_base = vcpu.sregs.gdtr.base;
        vcpu.vmcs.guest_idtr_base = vcpu.sregs.idtr.base;
        vcpu.vmcs.guest_cs_selector = vcpu.sregs.cs.selector;
        vcpu.vmcs.guest_cs_access_rights = vcpu.sregs.cs.access_rights;
        return;
    }

    Vmcb& vmcb = vmcbs_[vm_idx][vcpu_idx];
    vmcb.control.n_cr3 = vm.mapper.NptCr3();
    vmcb.save.cr0 = vcpu.sregs.cr0;
    vmcb.save.cr3 = vcpu.sregs.cr3;
    vmcb.save.cr4 = vcpu.sregs.cr4;
    vmcb.save.efer = vcpu.sregs.efer;
    vmcb.save.rip = vcpu.regs.rip;
    vmcb.save.rsp = vcpu.regs.rsp;
    vmcb.save.rflags = vcpu.regs.rflags;
    vmcb.save.rax = vcpu.regs.rax;
    vmcb.save.cs.selector = vcpu.sregs.cs.selector;
    vmcb.save.cs.limit = vcpu.sregs.cs.limit;
    vmcb.save.cs.base = vcpu.sregs.cs.base;
    vmcb.save.cs.attrib = static_cast<u16>(vcpu.sregs.cs.access_rights & 0xFFFFu);
    vmcb.save.gdtr.base = vcpu.sregs.gdtr.base;
    vmcb.save.gdtr.limit = vcpu.sregs.gdtr.limit;
    vmcb.save.idtr.base = vcpu.sregs.idtr.base;
    vmcb.save.idtr.limit = vcpu.sregs.idtr.limit;
}

VmmStatus VmmManager::ValidateVcpuState(const VmState& vm, u32 vm_idx, u32 vcpu_idx)
{
    VcpuState& vcpu = vms_[vm_idx].vcpus[vcpu_idx];
    if (vm.backend == VmmBackendKind::IntelVmx)
    {
        const VmcsValidationError err = ValidateVmcsEntry(vcpu.vmcs);
        vcpu.last_vmcs_error = err;
        return (err == VmcsValidationError::Ok) ? VmmStatus::Ok : VmmStatus::InvalidState;
    }

    const VmcbValidationError err = VmcbValidate(vmcbs_[vm_idx][vcpu_idx]);
    vcpu.last_vmcb_error = err;
    if (err != VmcbValidationError::Ok)
    {
        return VmmStatus::InvalidState;
    }
    return ValidateSvmExtraState(vcpu.regs, vcpu.sregs) ? VmmStatus::Ok : VmmStatus::InvalidState;
}

// ---------------------------------------------------------------------------
// VmmManager — VM & vCPU Lifecycle Ioctls
// ---------------------------------------------------------------------------

VmmStatus VmmManager::CreateVm(VmmBackendKind backend, u32* out_vm_handle)
{
    if (out_vm_handle == nullptr)
    {
        return VmmStatus::InvalidArg;
    }
    *out_vm_handle = kVmmInvalidHandle;

    if (backend != VmmBackendKind::IntelVmx && backend != VmmBackendKind::AmdSvm)
    {
        return VmmStatus::InvalidArg;
    }

    EnsureInitialized();

    u32 free_idx = kVmmMaxVms;
    for (u32 i = 0u; i < kVmmMaxVms; ++i)
    {
        if (!vms_[i].active)
        {
            free_idx = i;
            break;
        }
    }
    if (free_idx >= kVmmMaxVms)
    {
        return VmmStatus::LimitReached;
    }

    VmState& vm = vms_[free_idx];
    const GuestPagingMode paging_mode =
        (backend == VmmBackendKind::IntelVmx) ? GuestPagingMode::IntelEpt : GuestPagingMode::AmdNpt;
    const EptStatus ept_st = vm.mapper.Init(&ept_pool_, paging_mode, true, true);
    if (ept_st != EptStatus::Ok)
    {
        return MapEptStatus(ept_st);
    }

    vm.active = true;
    vm.backend = backend;
    vm.generation = NextGeneration(vm.generation);
    vm.builtin_ram_bitmap = 0u;
    ZeroMemory(vm.builtin_ram, sizeof(vm.builtin_ram));

    for (u32 slot_i = 0u; slot_i < kVmmMaxMemSlots; ++slot_i)
    {
        vm.slots[slot_i] = MemSlot{};
    }
    for (u32 cpu_i = 0u; cpu_i < kVmmMaxVcpusPerVm; ++cpu_i)
    {
        const u32 prev_cpu_gen = vm.vcpus[cpu_i].generation;
        vm.vcpus[cpu_i] = VcpuState{};
        vm.vcpus[cpu_i].generation = prev_cpu_gen;
        ZeroMemory(&vmcbs_[free_idx][cpu_i], sizeof(Vmcb));
    }

    *out_vm_handle = EncodeVmHandle(free_idx, vm.generation);
    return VmmStatus::Ok;
}

VmmStatus VmmManager::DestroyVm(u32 vm_handle)
{
    u32 vm_idx = 0u;
    if (!ResolveVm(vm_handle, &vm_idx))
    {
        return VmmStatus::InvalidHandle;
    }

    VmState& vm = vms_[vm_idx];
    vm.mapper.Reset();
    vm.active = false;
    vm.builtin_ram_bitmap = 0u;
    ZeroMemory(vm.builtin_ram, sizeof(vm.builtin_ram));

    for (u32 slot_i = 0u; slot_i < kVmmMaxMemSlots; ++slot_i)
    {
        vm.slots[slot_i] = MemSlot{};
    }
    for (u32 cpu_i = 0u; cpu_i < kVmmMaxVcpusPerVm; ++cpu_i)
    {
        const u32 next_cpu_gen = NextGeneration(vm.vcpus[cpu_i].generation);
        vm.vcpus[cpu_i] = VcpuState{};
        vm.vcpus[cpu_i].generation = next_cpu_gen;
        ZeroMemory(&vmcbs_[vm_idx][cpu_i], sizeof(Vmcb));
    }

    return VmmStatus::Ok;
}

VmmStatus VmmManager::CreateVcpu(u32 vm_handle, u32* out_vcpu_handle)
{
    if (out_vcpu_handle == nullptr)
    {
        return VmmStatus::InvalidArg;
    }
    *out_vcpu_handle = kVmmInvalidHandle;

    u32 vm_idx = 0u;
    if (!ResolveVm(vm_handle, &vm_idx))
    {
        return VmmStatus::InvalidHandle;
    }

    VmState& vm = vms_[vm_idx];
    u32 free_cpu = kVmmMaxVcpusPerVm;
    for (u32 i = 0u; i < kVmmMaxVcpusPerVm; ++i)
    {
        if (!vm.vcpus[i].active)
        {
            free_cpu = i;
            break;
        }
    }
    if (free_cpu >= kVmmMaxVcpusPerVm)
    {
        return VmmStatus::LimitReached;
    }

    VcpuState& vcpu = vm.vcpus[free_cpu];
    const u32 new_gen = NextGeneration(vcpu.generation);
    vcpu = VcpuState{};
    vcpu.active = true;
    vcpu.generation = new_gen;
    vcpu.vm_generation = vm.generation;

    // Initialize clean 64-bit IA-32e guest register defaults.
    vcpu.regs = VmmRegs{};
    vcpu.regs.rip = 0x0000000000001000ULL;
    vcpu.regs.rsp = 0x0000000000008000ULL;
    vcpu.regs.rflags = kRflagsFixed1;

    vcpu.sregs = VmmSregs{};
    vcpu.sregs.cr3 = 0x0000000000002000ULL;
    vcpu.sregs.cs.selector = 0x0008u;
    vcpu.sregs.cs.limit = 0xFFFFFFFFu;
    vcpu.sregs.cs.base = 0ULL;
    vcpu.sregs.cs.access_rights = kSegArLongModeBit;
    vcpu.sregs.gdtr.base = 0ULL;
    vcpu.sregs.gdtr.limit = 0xFFFFu;
    vcpu.sregs.idtr.base = 0ULL;
    vcpu.sregs.idtr.limit = 0xFFFFu;

    const u32 global_vcpu_id = vm_idx * kVmmMaxVcpusPerVm + free_cpu + 1u;

    if (vm.backend == VmmBackendKind::IntelVmx)
    {
        vcpu.sregs.cr0 = kCr0Pe | kCr0Ne | kCr0Pg;
        vcpu.sregs.cr4 = kCr4Pae | kCr4Vmxe;
        vcpu.sregs.efer = kEferLme | kEferLma | kEferNxe;

        vcpu.vmcs = VmcsShadowState{};
        vcpu.vmcs.pin_based_ctls = kVmxPinExtIntrExiting | kVmxPinNmiExiting;
        vcpu.vmcs.cpu_based_ctls = kVmxProcHltExiting | kVmxProcUncondIoExiting | kVmxProcActivateSecondary;
        vcpu.vmcs.secondary_cpu_based_ctls = kVmxSecProcEnableEpt | kVmxSecProcEnableVpid;
        vcpu.vmcs.vm_exit_ctls = kVmxExitHostAddrSpaceSize | kVmxExitSaveIa32Efer | kVmxExitLoadIa32Efer;
        vcpu.vmcs.vm_entry_ctls = kVmxEntryIa32eGuest | kVmxEntryLoadIa32Efer;
        vcpu.vmcs.vpid = static_cast<u16>(global_vcpu_id);
        vcpu.vmcs.vmcs_link_pointer = 0xFFFFFFFFFFFFFFFFULL;
    }
    else
    {
        vcpu.sregs.cr0 = kCr0Pe | kCr0Pg;
        vcpu.sregs.cr4 = kCr4Pae;
        vcpu.sregs.efer = kEferSvme | kEferLme | kEferLma | kEferNxe;

        Vmcb& vmcb = vmcbs_[vm_idx][free_cpu];
        ZeroMemory(&vmcb, sizeof(Vmcb));
        vmcb.control.guest_asid = global_vcpu_id;
        vmcb.control.intercept_misc1 = kSvmInterceptCpuid | kSvmInterceptHlt | kSvmInterceptIoio;
        vmcb.control.intercept_misc2 = kSvmInterceptVmrun | kSvmInterceptVmmcall;
        vmcb.control.iopm_base_pa =
            kVmmSyntheticIopmBase + static_cast<u64>(global_vcpu_id - 1u) * kVmmSyntheticIopmStride;
        vmcb.control.np_enable = kSvmNpEnableBit;
    }

    SyncVcpuArchState(vm, vm_idx, free_cpu);
    if (ValidateVcpuState(vm, vm_idx, free_cpu) != VmmStatus::Ok)
    {
        vcpu.active = false;
        return VmmStatus::InternalError;
    }

    *out_vcpu_handle = EncodeVcpuHandle(vm_idx, free_cpu, vcpu.generation);
    return VmmStatus::Ok;
}

// ---------------------------------------------------------------------------
// VmmManager — Memory Regions (`SetUserMemoryRegion`)
// ---------------------------------------------------------------------------

VmmStatus VmmManager::SetUserMemoryRegion(u32 vm_handle, const VmmMemoryRegion& region)
{
    u32 vm_idx = 0u;
    if (!ResolveVm(vm_handle, &vm_idx))
    {
        return VmmStatus::InvalidHandle;
    }
    if (region.slot >= kVmmMaxMemSlots)
    {
        return VmmStatus::InvalidArg;
    }

    VmState& vm = vms_[vm_idx];
    MemSlot& target_slot = vm.slots[region.slot];

    // KVM semantics: memory_size == 0 deletes an active slot.
    if (region.memory_size == 0ULL)
    {
        if (!target_slot.active)
        {
            return VmmStatus::InvalidArg;
        }
        if (!target_slot.is_mmio)
        {
            const u64 page_count = target_slot.memory_size / kEptPageSize4K;
            for (u64 p = 0ULL; p < page_count; ++p)
            {
                (void)vm.mapper.UnmapPage4K(target_slot.guest_phys_addr + p * kEptPageSize4K);
            }
            if (target_slot.uses_builtin_ram)
            {
                const u32 old_mask =
                    MakePageBitRangeMask(target_slot.builtin_start_page, target_slot.builtin_page_count);
                vm.builtin_ram_bitmap &= ~old_mask;
            }
        }
        target_slot = MemSlot{};
        return VmmStatus::Ok;
    }

    // 1. Page alignment check.
    if ((region.guest_phys_addr & (kEptPageSize4K - 1ULL)) != 0ULL ||
        (region.memory_size & (kEptPageSize4K - 1ULL)) != 0ULL)
    {
        return VmmStatus::Misaligned;
    }

    // 2. Canonical GPA bounds and overflow check.
    if (region.guest_phys_addr >= kVmmMaxCanonicalGpa ||
        region.memory_size > (kVmmMaxCanonicalGpa - region.guest_phys_addr) || region.memory_size > kVmmSlotHpaStride)
    {
        return VmmStatus::OutOfRange;
    }

    // 3. Permission, memory type, and W^X validation for RAM slots.
    if (!region.is_mmio)
    {
        if (!IsValidEptMemType(region.mem_type))
        {
            return VmmStatus::InvalidArg;
        }
        if (region.perms_rwx == kEptPermNone || (region.perms_rwx & static_cast<u8>(~kEptPermRwx)) != 0u)
        {
            return VmmStatus::InvalidPerms;
        }
        if ((region.perms_rwx & kEptPermWrite) != 0u && (region.perms_rwx & kEptPermRead) == 0u)
        {
            return VmmStatus::InvalidPerms;
        }
        if (vm.backend == VmmBackendKind::AmdSvm && (region.perms_rwx & kEptPermRead) == 0u)
        {
            return VmmStatus::InvalidPerms;
        }
        if ((region.perms_rwx & kEptPermWrite) != 0u && (region.perms_rwx & kEptPermExec) != 0u)
        {
            return VmmStatus::WxViolation;
        }
    }

    // 4. Non-overlap check against all other active slots in this VM.
    const u64 new_start = region.guest_phys_addr;
    const u64 new_end = region.guest_phys_addr + region.memory_size;
    for (u32 i = 0u; i < kVmmMaxMemSlots; ++i)
    {
        if (i == region.slot || !vm.slots[i].active)
        {
            continue;
        }
        const u64 old_start = vm.slots[i].guest_phys_addr;
        const u64 old_end = old_start + vm.slots[i].memory_size;
        if (new_start < old_end && old_start < new_end)
        {
            return VmmStatus::Overlap;
        }
    }

    // 5. Pre-validate built-in RAM availability when caller did not provide backing storage.
    const MemSlot saved_old = target_slot;
    const u32 old_ram_mask = (saved_old.active && saved_old.uses_builtin_ram)
                                 ? MakePageBitRangeMask(saved_old.builtin_start_page, saved_old.builtin_page_count)
                                 : 0u;

    bool uses_builtin = false;
    u16 alloc_start_page = 0u;
    u16 alloc_page_count = 0u;
    u8* resolved_backing = nullptr;

    if (!region.is_mmio)
    {
        if (region.host_backing != nullptr)
        {
            resolved_backing = region.host_backing;
        }
        else
        {
            const u64 needed_pages = region.memory_size / kEptPageSize4K;
            if (needed_pages > static_cast<u64>(kVmmGuestRamPages))
            {
                return VmmStatus::OutOfRange;
            }
            alloc_page_count = static_cast<u16>(needed_pages);
            const u32 avail_bitmap = vm.builtin_ram_bitmap & ~old_ram_mask;
            if (!FindContiguousFreePages(avail_bitmap, alloc_page_count, &alloc_start_page))
            {
                return VmmStatus::OutOfMemory;
            }
            uses_builtin = true;
            resolved_backing = vm.builtin_ram + static_cast<usize>(alloc_start_page) * kEptPageSize;
        }
    }

    // 6. Unmap previous pages if replacing an active non-MMIO slot.
    if (saved_old.active && !saved_old.is_mmio)
    {
        const u64 old_pages = saved_old.memory_size / kEptPageSize4K;
        for (u64 p = 0ULL; p < old_pages; ++p)
        {
            (void)vm.mapper.UnmapPage4K(saved_old.guest_phys_addr + p * kEptPageSize4K);
        }
    }

    // 7. Map new 4 KiB pages into EPT/NPT (with full unwind on failure).
    const u64 hpa_base = kVmmSyntheticHpaBase + static_cast<u64>(vm_idx) * kVmmVmHpaStride +
                         static_cast<u64>(region.slot) * kVmmSlotHpaStride;
    if (!region.is_mmio)
    {
        const u64 num_pages = region.memory_size / kEptPageSize4K;
        for (u64 p = 0ULL; p < num_pages; ++p)
        {
            const u64 page_gpa = region.guest_phys_addr + p * kEptPageSize4K;
            const u64 page_hpa = hpa_base + p * kEptPageSize4K;
            const EptStatus st = vm.mapper.MapPage4K(page_gpa, page_hpa, region.perms_rwx, region.mem_type);
            if (st != EptStatus::Ok)
            {
                for (u64 u = 0ULL; u < p; ++u)
                {
                    (void)vm.mapper.UnmapPage4K(region.guest_phys_addr + u * kEptPageSize4K);
                }
                if (saved_old.active && !saved_old.is_mmio)
                {
                    const u64 restore_pages = saved_old.memory_size / kEptPageSize4K;
                    for (u64 r = 0ULL; r < restore_pages; ++r)
                    {
                        (void)vm.mapper.MapPage4K(saved_old.guest_phys_addr + r * kEptPageSize4K,
                                                  saved_old.hpa_base + r * kEptPageSize4K, saved_old.perms_rwx,
                                                  saved_old.mem_type);
                    }
                }
                return MapEptStatus(st);
            }
        }
    }

    // 8. Commit slot metadata and built-in RAM allocation.
    vm.builtin_ram_bitmap &= ~old_ram_mask;
    if (uses_builtin)
    {
        vm.builtin_ram_bitmap |= MakePageBitRangeMask(alloc_start_page, alloc_page_count);
        // Reconfiguring an active built-in RAM slot (new perms, GPA or size)
        // keeps its guest RAM (DuetOS semantics; KVM itself does not allow
        // resizing an existing memslot): the first min(old, new) bytes move to the new allocation (which may
        // overlap the old pages, hence the overlap-safe move) and only the
        // grown tail is zeroed. A fresh slot, or one that was caller-backed,
        // starts zeroed; caller-backed bytes stay in the caller's buffer.
        usize preserved = 0u;
        if (saved_old.active && saved_old.uses_builtin_ram && saved_old.host_backing != nullptr)
        {
            const u64 keep = (saved_old.memory_size < region.memory_size) ? saved_old.memory_size : region.memory_size;
            preserved = static_cast<usize>(keep);
            MoveMemory(resolved_backing, saved_old.host_backing, preserved);
        }
        ZeroMemory(resolved_backing + preserved, static_cast<usize>(region.memory_size) - preserved);
    }

    target_slot = MemSlot{};
    target_slot.active = true;
    target_slot.is_mmio = region.is_mmio;
    target_slot.uses_builtin_ram = uses_builtin;
    target_slot.perms_rwx = region.is_mmio ? kEptPermNone : region.perms_rwx;
    target_slot.mem_type = region.mem_type;
    target_slot.builtin_start_page = alloc_start_page;
    target_slot.builtin_page_count = alloc_page_count;
    target_slot.guest_phys_addr = region.guest_phys_addr;
    target_slot.memory_size = region.memory_size;
    target_slot.hpa_base = region.is_mmio ? 0ULL : hpa_base;
    target_slot.host_backing = resolved_backing;
    return VmmStatus::Ok;
}

// ---------------------------------------------------------------------------
// VmmManager — Register Get/Set with Wave 20 VMCS/VMCB Validation
// ---------------------------------------------------------------------------

VmmStatus VmmManager::GetRegs(u32 vcpu_handle, VmmRegs* out_regs) const
{
    if (out_regs == nullptr)
    {
        return VmmStatus::InvalidArg;
    }
    u32 vm_idx = 0u;
    u32 vcpu_idx = 0u;
    if (!ResolveVcpu(vcpu_handle, &vm_idx, &vcpu_idx))
    {
        return VmmStatus::InvalidHandle;
    }
    *out_regs = vms_[vm_idx].vcpus[vcpu_idx].regs;
    return VmmStatus::Ok;
}

VmmStatus VmmManager::SetRegs(u32 vcpu_handle, const VmmRegs& regs)
{
    u32 vm_idx = 0u;
    u32 vcpu_idx = 0u;
    if (!ResolveVcpu(vcpu_handle, &vm_idx, &vcpu_idx))
    {
        return VmmStatus::InvalidHandle;
    }

    VmState& vm = vms_[vm_idx];
    VcpuState& vcpu = vm.vcpus[vcpu_idx];

    if (vm.backend == VmmBackendKind::IntelVmx)
    {
        VmcsShadowState candidate = vcpu.vmcs;
        candidate.guest_rip = regs.rip;
        candidate.guest_rsp = regs.rsp;
        candidate.guest_rflags = regs.rflags;
        const VmcsValidationError err = ValidateVmcsEntry(candidate);
        vcpu.last_vmcs_error = err;
        if (err != VmcsValidationError::Ok)
        {
            return VmmStatus::InvalidState;
        }
        vcpu.regs = regs;
        vcpu.vmcs = candidate;
    }
    else
    {
        Vmcb& vmcb = vmcbs_[vm_idx][vcpu_idx];
        const u64 prev_rip = vmcb.save.rip;
        const u64 prev_rsp = vmcb.save.rsp;
        const u64 prev_rflags = vmcb.save.rflags;
        const u64 prev_rax = vmcb.save.rax;

        vmcb.save.rip = regs.rip;
        vmcb.save.rsp = regs.rsp;
        vmcb.save.rflags = regs.rflags;
        vmcb.save.rax = regs.rax;

        const VmcbValidationError err = VmcbValidate(vmcb);
        vcpu.last_vmcb_error = err;
        if (err != VmcbValidationError::Ok || !ValidateSvmExtraState(regs, vcpu.sregs))
        {
            vmcb.save.rip = prev_rip;
            vmcb.save.rsp = prev_rsp;
            vmcb.save.rflags = prev_rflags;
            vmcb.save.rax = prev_rax;
            return VmmStatus::InvalidState;
        }
        vcpu.regs = regs;
    }

    vcpu.pending_io_in = false;
    vcpu.pending_mmio_read = false;
    return VmmStatus::Ok;
}

VmmStatus VmmManager::GetSregs(u32 vcpu_handle, VmmSregs* out_sregs) const
{
    if (out_sregs == nullptr)
    {
        return VmmStatus::InvalidArg;
    }
    u32 vm_idx = 0u;
    u32 vcpu_idx = 0u;
    if (!ResolveVcpu(vcpu_handle, &vm_idx, &vcpu_idx))
    {
        return VmmStatus::InvalidHandle;
    }
    *out_sregs = vms_[vm_idx].vcpus[vcpu_idx].sregs;
    return VmmStatus::Ok;
}

VmmStatus VmmManager::SetSregs(u32 vcpu_handle, const VmmSregs& sregs)
{
    u32 vm_idx = 0u;
    u32 vcpu_idx = 0u;
    if (!ResolveVcpu(vcpu_handle, &vm_idx, &vcpu_idx))
    {
        return VmmStatus::InvalidHandle;
    }

    VmState& vm = vms_[vm_idx];
    VcpuState& vcpu = vm.vcpus[vcpu_idx];

    if (vm.backend == VmmBackendKind::IntelVmx)
    {
        VmcsShadowState candidate = vcpu.vmcs;
        candidate.guest_cr0 = sregs.cr0;
        candidate.guest_cr3 = sregs.cr3;
        candidate.guest_cr4 = sregs.cr4;
        candidate.guest_efer = sregs.efer;
        candidate.guest_gdtr_base = sregs.gdtr.base;
        candidate.guest_idtr_base = sregs.idtr.base;
        candidate.guest_cs_selector = sregs.cs.selector;
        candidate.guest_cs_access_rights = sregs.cs.access_rights;
        const VmcsValidationError err = ValidateVmcsEntry(candidate);
        vcpu.last_vmcs_error = err;
        if (err != VmcsValidationError::Ok)
        {
            return VmmStatus::InvalidState;
        }
        vcpu.sregs = sregs;
        vcpu.vmcs = candidate;
        return VmmStatus::Ok;
    }

    Vmcb& vmcb = vmcbs_[vm_idx][vcpu_idx];
    const u64 prev_cr0 = vmcb.save.cr0;
    const u64 prev_cr3 = vmcb.save.cr3;
    const u64 prev_cr4 = vmcb.save.cr4;
    const u64 prev_efer = vmcb.save.efer;
    const VmcbSeg prev_cs = vmcb.save.cs;
    const VmcbSeg prev_gdtr = vmcb.save.gdtr;
    const VmcbSeg prev_idtr = vmcb.save.idtr;

    vmcb.save.cr0 = sregs.cr0;
    vmcb.save.cr3 = sregs.cr3;
    vmcb.save.cr4 = sregs.cr4;
    vmcb.save.efer = sregs.efer;
    vmcb.save.cs.selector = sregs.cs.selector;
    vmcb.save.cs.limit = sregs.cs.limit;
    vmcb.save.cs.base = sregs.cs.base;
    vmcb.save.cs.attrib = static_cast<u16>(sregs.cs.access_rights & 0xFFFFu);
    vmcb.save.gdtr.base = sregs.gdtr.base;
    vmcb.save.gdtr.limit = sregs.gdtr.limit;
    vmcb.save.idtr.base = sregs.idtr.base;
    vmcb.save.idtr.limit = sregs.idtr.limit;

    const VmcbValidationError err = VmcbValidate(vmcb);
    vcpu.last_vmcb_error = err;
    if (err != VmcbValidationError::Ok || !ValidateSvmExtraState(vcpu.regs, sregs))
    {
        vmcb.save.cr0 = prev_cr0;
        vmcb.save.cr3 = prev_cr3;
        vmcb.save.cr4 = prev_cr4;
        vmcb.save.efer = prev_efer;
        vmcb.save.cs = prev_cs;
        vmcb.save.gdtr = prev_gdtr;
        vmcb.save.idtr = prev_idtr;
        return VmmStatus::InvalidState;
    }

    vcpu.sregs = sregs;
    return VmmStatus::Ok;
}

// ---------------------------------------------------------------------------
// VmmManager — Flat Guest Binary Loader & Host Memory Inspection
// ---------------------------------------------------------------------------

VmmStatus VmmManager::LoadFlatGuestBinary(u32 vm_handle, u64 load_gpa, const u8* image, usize image_size)
{
    if (image == nullptr || image_size == 0u)
    {
        return VmmStatus::InvalidArg;
    }
    u32 vm_idx = 0u;
    if (!ResolveVm(vm_handle, &vm_idx))
    {
        return VmmStatus::InvalidHandle;
    }
    if (load_gpa >= kVmmMaxCanonicalGpa || static_cast<u64>(image_size) > (kVmmMaxCanonicalGpa - load_gpa))
    {
        return VmmStatus::OutOfRange;
    }

    VmState& vm = vms_[vm_idx];

    // Pass 1: verify every target page is EPT/NPT-mapped and backed by RAM (transactional).
    usize offset = 0u;
    while (offset < image_size)
    {
        const u64 cur_gpa = load_gpa + static_cast<u64>(offset);
        const u64 page_rem = kEptPageSize4K - (cur_gpa & (kEptPageSize4K - 1ULL));
        const usize rem = image_size - offset;
        const usize chunk = (static_cast<u64>(rem) < page_rem) ? rem : static_cast<usize>(page_rem);

        u64 hpa = 0ULL;
        u64 fault_bits = 0ULL;
        const EptStatus st = vm.mapper.TranslateGpa(cur_gpa, kEptPermRead, &hpa, &fault_bits);
        if (st != EptStatus::Ok)
        {
            return (st == EptStatus::NotPresent || st == EptStatus::PermissionDenied) ? VmmStatus::NotMapped
                                                                                      : MapEptStatus(st);
        }
        if (ResolveHpaToHost(vm, hpa) == nullptr)
        {
            return VmmStatus::NotMapped;
        }
        offset += chunk;
    }

    // Pass 2: copy image bytes into guest RAM via EPT/NPT-translated HPAs.
    offset = 0u;
    while (offset < image_size)
    {
        const u64 cur_gpa = load_gpa + static_cast<u64>(offset);
        const u64 page_rem = kEptPageSize4K - (cur_gpa & (kEptPageSize4K - 1ULL));
        const usize rem = image_size - offset;
        const usize chunk = (static_cast<u64>(rem) < page_rem) ? rem : static_cast<usize>(page_rem);

        u64 hpa = 0ULL;
        u64 fault_bits = 0ULL;
        const EptStatus st = vm.mapper.TranslateGpa(cur_gpa, kEptPermRead, &hpa, &fault_bits);
        if (st != EptStatus::Ok)
        {
            return VmmStatus::InternalError;
        }
        u8* dst = ResolveHpaToHost(vm, hpa);
        if (dst == nullptr)
        {
            return VmmStatus::InternalError;
        }
        for (usize i = 0u; i < chunk; ++i)
        {
            dst[i] = image[offset + i];
        }
        offset += chunk;
    }

    return VmmStatus::Ok;
}

VmmStatus VmmManager::ReadGuestMemory(u32 vm_handle, u64 gpa, u8* out_buf, usize len)
{
    if (out_buf == nullptr || len == 0u)
    {
        return VmmStatus::InvalidArg;
    }
    u32 vm_idx = 0u;
    if (!ResolveVm(vm_handle, &vm_idx))
    {
        return VmmStatus::InvalidHandle;
    }
    if (gpa >= kVmmMaxCanonicalGpa || static_cast<u64>(len) > (kVmmMaxCanonicalGpa - gpa))
    {
        return VmmStatus::OutOfRange;
    }

    VmState& vm = vms_[vm_idx];
    usize offset = 0u;
    while (offset < len)
    {
        const u64 cur_gpa = gpa + static_cast<u64>(offset);
        const u64 page_rem = kEptPageSize4K - (cur_gpa & (kEptPageSize4K - 1ULL));
        const usize rem = len - offset;
        const usize chunk = (static_cast<u64>(rem) < page_rem) ? rem : static_cast<usize>(page_rem);

        u64 hpa = 0ULL;
        u64 fault_bits = 0ULL;
        const EptStatus st = vm.mapper.TranslateGpa(cur_gpa, kEptPermRead, &hpa, &fault_bits);
        if (st != EptStatus::Ok)
        {
            return (st == EptStatus::NotPresent || st == EptStatus::PermissionDenied) ? VmmStatus::NotMapped
                                                                                      : MapEptStatus(st);
        }
        const u8* src = ResolveHpaToHost(vm, hpa);
        if (src == nullptr)
        {
            return VmmStatus::NotMapped;
        }
        for (usize i = 0u; i < chunk; ++i)
        {
            out_buf[offset + i] = src[i];
        }
        offset += chunk;
    }
    return VmmStatus::Ok;
}

// ---------------------------------------------------------------------------
// VmmManager — Exit Populators & Synthetic Instruction Interpreter
// ---------------------------------------------------------------------------

void VmmManager::PopulateEptViolationExit(const VmState& vm, u64 fault_gpa, u64 fault_bits, u8 access_rwx, bool present,
                                          u64 fault_rip, VmmExitInfo* out_exit) const
{
    *out_exit = VmmExitInfo{};
    out_exit->reason = VmmExitReason::EptViolation;
    out_exit->backend = vm.backend;
    out_exit->rip = fault_rip;
    out_exit->ept.gpa = fault_gpa;
    out_exit->ept.fault_bits = fault_bits;
    out_exit->ept.read = (access_rwx & kEptPermRead) != 0u;
    out_exit->ept.write = (access_rwx & kEptPermWrite) != 0u;
    out_exit->ept.exec = (access_rwx & kEptPermExec) != 0u;
    out_exit->ept.present = present;

    if (vm.backend == VmmBackendKind::IntelVmx)
    {
        out_exit->vmx_exit = DecodeVmxExit(kVmxExitEptViolation, fault_bits, fault_gpa, 0u);
    }
    else
    {
        out_exit->svm_exit = DecodeSvmExit(kSvmExitNpf, fault_bits, fault_gpa);
    }
}

void VmmManager::PopulateIoExit(const VmState& vm, u16 port, u8 access_bytes, bool is_in, bool is_imm, u32 data,
                                u32 instr_len, u64 next_rip, VmmExitInfo* out_exit) const
{
    *out_exit = VmmExitInfo{};
    out_exit->reason = is_in ? VmmExitReason::IoIn : VmmExitReason::IoOut;
    out_exit->backend = vm.backend;
    out_exit->rip = next_rip;
    out_exit->io.port = port;
    out_exit->io.access_bytes = access_bytes;
    out_exit->io.is_in = is_in;
    out_exit->io.is_imm = is_imm;
    out_exit->io.data = data;

    if (vm.backend == VmmBackendKind::IntelVmx)
    {
        const u64 sz_code = (access_bytes == 1u) ? 0ULL : ((access_bytes == 2u) ? 1ULL : 3ULL);
        u64 io_qual = sz_code | (static_cast<u64>(port) << 16u);
        if (is_in)
        {
            io_qual |= (1ULL << 3u);
        }
        if (is_imm)
        {
            io_qual |= (1ULL << 6u);
        }
        out_exit->vmx_exit = DecodeVmxExit(kVmxExitIoInstruction, io_qual, 0ULL, instr_len);
    }
    else
    {
        u64 info1 = static_cast<u64>(port) << 16u;
        if (is_in)
        {
            info1 |= (1ULL << 0u);
        }
        if (access_bytes == 1u)
        {
            info1 |= (1ULL << 4u);
        }
        else if (access_bytes == 2u)
        {
            info1 |= (1ULL << 5u);
        }
        else
        {
            info1 |= (1ULL << 6u);
        }
        out_exit->svm_exit = DecodeSvmExit(kSvmExitIoio, info1, next_rip);
    }
}

void VmmManager::PopulateMmioExit(const VmState& vm, u64 gpa, u8 access_bytes, bool is_write, u8 dest_reg, u64 data,
                                  u64 next_rip, VmmExitInfo* out_exit) const
{
    *out_exit = VmmExitInfo{};
    out_exit->reason = is_write ? VmmExitReason::MmioWrite : VmmExitReason::MmioRead;
    out_exit->backend = vm.backend;
    out_exit->rip = next_rip;
    out_exit->mmio.gpa = gpa;
    out_exit->mmio.access_bytes = access_bytes;
    out_exit->mmio.is_write = is_write;
    out_exit->mmio.dest_reg = dest_reg;
    out_exit->mmio.data = data;

    const u8 access_perm = is_write ? kEptPermWrite : kEptPermRead;
    const u64 fault_bits = BuildFallbackFaultBits(vm.backend, access_perm, false);
    if (vm.backend == VmmBackendKind::IntelVmx)
    {
        out_exit->vmx_exit = DecodeVmxExit(kVmxExitEptViolation, fault_bits, gpa, 0u);
    }
    else
    {
        out_exit->svm_exit = DecodeSvmExit(kSvmExitNpf, fault_bits, gpa);
    }
}

bool VmmManager::FetchGuestByte(VmState& vm, u64 start_rip, u64* cursor_rip, u8* out_byte, VmmExitInfo* out_exit)
{
    const u64 cur = *cursor_rip;
    if (!IsCanonicalAddress(cur) || cur >= kEptMaxGpa)
    {
        const u64 bits = BuildFallbackFaultBits(vm.backend, kEptPermExec, false);
        PopulateEptViolationExit(vm, cur, bits, kEptPermExec, false, start_rip, out_exit);
        return false;
    }

    u64 hpa = 0ULL;
    u64 fault_bits = 0ULL;
    const EptStatus st = vm.mapper.TranslateGpa(cur, kEptPermExec, &hpa, &fault_bits);
    if (st != EptStatus::Ok)
    {
        const bool present = (st == EptStatus::PermissionDenied);
        const u64 eff_bits =
            (fault_bits != 0ULL) ? fault_bits : BuildFallbackFaultBits(vm.backend, kEptPermExec, present);
        PopulateEptViolationExit(vm, cur, eff_bits, kEptPermExec, present, start_rip, out_exit);
        return false;
    }

    const u8* host_ptr = ResolveHpaToHost(vm, hpa);
    if (host_ptr == nullptr)
    {
        *out_exit = VmmExitInfo{};
        out_exit->reason = VmmExitReason::InternalError;
        out_exit->backend = vm.backend;
        out_exit->rip = start_rip;
        return false;
    }

    *out_byte = *host_ptr;
    *cursor_rip = cur + 1ULL;
    return true;
}

bool VmmManager::FetchGuestUnsigned(VmState& vm, u64 start_rip, u64* cursor_rip, u8 width, u64* out_val,
                                    VmmExitInfo* out_exit)
{
    u64 accum = 0ULL;
    for (u8 i = 0u; i < width; ++i)
    {
        u8 b = 0u;
        if (!FetchGuestByte(vm, start_rip, cursor_rip, &b, out_exit))
        {
            return false;
        }
        accum |= (static_cast<u64>(b) << (static_cast<u32>(i) * 8u));
    }
    *out_val = accum;
    return true;
}

VmmManager::StepResult VmmManager::ExecuteGuestDataWrite(VmState& vm, u32 vcpu_idx, u64 gpa, u8 access_bytes, u64 value,
                                                         u64 start_rip, u64 next_rip, VmmExitInfo* out_exit)
{
    if (gpa >= kEptMaxGpa || static_cast<u64>(access_bytes) > (kEptMaxGpa - gpa))
    {
        const u64 bits = BuildFallbackFaultBits(vm.backend, kEptPermWrite, false);
        PopulateEptViolationExit(vm, gpa, bits, kEptPermWrite, false, start_rip, out_exit);
        return StepResult::Exit;
    }

    u8* dst_bytes[8] = {};
    for (u8 i = 0u; i < access_bytes; ++i)
    {
        const u64 cur_gpa = gpa + static_cast<u64>(i);
        u64 hpa = 0ULL;
        u64 fault_bits = 0ULL;
        const EptStatus st = vm.mapper.TranslateGpa(cur_gpa, kEptPermWrite, &hpa, &fault_bits);
        if (st == EptStatus::Ok)
        {
            u8* ptr = ResolveHpaToHost(vm, hpa);
            if (ptr == nullptr)
            {
                *out_exit = VmmExitInfo{};
                out_exit->reason = VmmExitReason::InternalError;
                out_exit->backend = vm.backend;
                out_exit->rip = start_rip;
                return StepResult::Exit;
            }
            dst_bytes[i] = ptr;
            continue;
        }

        if (st == EptStatus::NotPresent && i == 0u && IsMmioRange(vm, gpa, access_bytes))
        {
            vm.vcpus[vcpu_idx].regs.rip = next_rip;
            PopulateMmioExit(vm, gpa, access_bytes, true, 0u, value, next_rip, out_exit);
            return StepResult::Exit;
        }

        const bool present = (st == EptStatus::PermissionDenied);
        const u64 eff_bits =
            (fault_bits != 0ULL) ? fault_bits : BuildFallbackFaultBits(vm.backend, kEptPermWrite, present);
        PopulateEptViolationExit(vm, cur_gpa, eff_bits, kEptPermWrite, present, start_rip, out_exit);
        return StepResult::Exit;
    }

    for (u8 i = 0u; i < access_bytes; ++i)
    {
        *dst_bytes[i] = static_cast<u8>((value >> (static_cast<u32>(i) * 8u)) & 0xFFULL);
    }
    vm.vcpus[vcpu_idx].regs.rip = next_rip;
    return StepResult::Continue;
}

VmmManager::StepResult VmmManager::ExecuteGuestDataRead(VmState& vm, u32 vcpu_idx, u64 gpa, u8 access_bytes,
                                                        u8 dest_reg, bool has_rex, u64 start_rip, u64 next_rip,
                                                        VmmExitInfo* out_exit)
{
    if (gpa >= kEptMaxGpa || static_cast<u64>(access_bytes) > (kEptMaxGpa - gpa))
    {
        const u64 bits = BuildFallbackFaultBits(vm.backend, kEptPermRead, false);
        PopulateEptViolationExit(vm, gpa, bits, kEptPermRead, false, start_rip, out_exit);
        return StepResult::Exit;
    }

    const u8* src_bytes[8] = {};
    for (u8 i = 0u; i < access_bytes; ++i)
    {
        const u64 cur_gpa = gpa + static_cast<u64>(i);
        u64 hpa = 0ULL;
        u64 fault_bits = 0ULL;
        const EptStatus st = vm.mapper.TranslateGpa(cur_gpa, kEptPermRead, &hpa, &fault_bits);
        if (st == EptStatus::Ok)
        {
            const u8* ptr = ResolveHpaToHost(vm, hpa);
            if (ptr == nullptr)
            {
                *out_exit = VmmExitInfo{};
                out_exit->reason = VmmExitReason::InternalError;
                out_exit->backend = vm.backend;
                out_exit->rip = start_rip;
                return StepResult::Exit;
            }
            src_bytes[i] = ptr;
            continue;
        }

        if (st == EptStatus::NotPresent && i == 0u && IsMmioRange(vm, gpa, access_bytes))
        {
            VcpuState& vcpu = vm.vcpus[vcpu_idx];
            vcpu.regs.rip = next_rip;
            vcpu.pending_mmio_read = true;
            vcpu.pending_mmio_reg = dest_reg;
            vcpu.pending_mmio_bytes = access_bytes;
            vcpu.pending_mmio_has_rex = has_rex;
            PopulateMmioExit(vm, gpa, access_bytes, false, dest_reg, 0ULL, next_rip, out_exit);
            return StepResult::Exit;
        }

        const bool present = (st == EptStatus::PermissionDenied);
        const u64 eff_bits =
            (fault_bits != 0ULL) ? fault_bits : BuildFallbackFaultBits(vm.backend, kEptPermRead, present);
        PopulateEptViolationExit(vm, cur_gpa, eff_bits, kEptPermRead, present, start_rip, out_exit);
        return StepResult::Exit;
    }

    u64 loaded = 0ULL;
    for (u8 i = 0u; i < access_bytes; ++i)
    {
        loaded |= (static_cast<u64>(*src_bytes[i]) << (static_cast<u32>(i) * 8u));
    }
    WriteRegSized(vm.vcpus[vcpu_idx].regs, dest_reg, access_bytes, has_rex, loaded);
    vm.vcpus[vcpu_idx].regs.rip = next_rip;
    return StepResult::Continue;
}

VmmManager::StepResult VmmManager::StepOneInstruction(VmState& vm, u32 vcpu_idx, VmmExitInfo* out_exit)
{
    VcpuState& vcpu = vm.vcpus[vcpu_idx];
    const u64 start_rip = vcpu.regs.rip;
    u64 cursor_rip = start_rip;

    bool op_size_16 = false;
    bool has_rex = false;
    bool rex_w = false;
    bool rex_r = false;
    bool rex_x = false;
    bool rex_b = false;

    u8 opcode = 0u;
    bool got_opcode = false;
    for (u32 prefix_i = 0u; prefix_i < 4u; ++prefix_i)
    {
        u8 b = 0u;
        if (!FetchGuestByte(vm, start_rip, &cursor_rip, &b, out_exit))
        {
            return StepResult::Exit;
        }
        if (b == 0x66u)
        {
            op_size_16 = true;
            // Intel SDM Vol. 2A §2.2.1: a REX prefix only takes effect when it
            // immediately precedes the opcode. A legacy prefix after it makes
            // the CPU ignore it, so drop any REX already seen; otherwise
            // `48 66 B8` would decode an 8-byte immediate the CPU never reads.
            has_rex = false;
            rex_w = false;
            rex_r = false;
            rex_x = false;
            rex_b = false;
            continue;
        }
        if (b >= 0x40u && b <= 0x4Fu)
        {
            has_rex = true;
            rex_w = (b & 0x08u) != 0u;
            rex_r = (b & 0x04u) != 0u;
            rex_x = (b & 0x02u) != 0u;
            rex_b = (b & 0x01u) != 0u;
            continue;
        }
        opcode = b;
        got_opcode = true;
        break;
    }

    if (!got_opcode)
    {
        *out_exit = VmmExitInfo{};
        out_exit->reason = VmmExitReason::InternalError;
        out_exit->backend = vm.backend;
        out_exit->rip = start_rip;
        return StepResult::Exit;
    }

    // 1. NOP (0x90)
    if (opcode == 0x90u)
    {
        vcpu.regs.rip = cursor_rip;
        return StepResult::Continue;
    }

    // 2. HLT (0xF4)
    if (opcode == 0xF4u)
    {
        vcpu.regs.rip = cursor_rip;
        *out_exit = VmmExitInfo{};
        out_exit->reason = VmmExitReason::Hlt;
        out_exit->backend = vm.backend;
        out_exit->rip = cursor_rip;
        if (vm.backend == VmmBackendKind::IntelVmx)
        {
            out_exit->vmx_exit = DecodeVmxExit(kVmxExitHlt, 0ULL, 0ULL, static_cast<u32>(cursor_rip - start_rip));
        }
        else
        {
            out_exit->svm_exit = DecodeSvmExit(kSvmExitHlt, 0ULL, cursor_rip);
        }
        return StepResult::Exit;
    }

    // 3. Two-byte 0x0F opcodes: CPUID (0x0F 0xA2), UD2 (0x0F 0x0B)
    if (opcode == 0x0Fu)
    {
        u8 op2 = 0u;
        if (!FetchGuestByte(vm, start_rip, &cursor_rip, &op2, out_exit))
        {
            return StepResult::Exit;
        }
        if (op2 == 0xA2u)
        {
            vcpu.regs.rip = cursor_rip;
            *out_exit = VmmExitInfo{};
            out_exit->reason = VmmExitReason::Cpuid;
            out_exit->backend = vm.backend;
            out_exit->rip = cursor_rip;
            out_exit->cpuid.leaf = static_cast<u32>(vcpu.regs.rax & 0xFFFFFFFFULL);
            out_exit->cpuid.subleaf = static_cast<u32>(vcpu.regs.rcx & 0xFFFFFFFFULL);
            if (vm.backend == VmmBackendKind::IntelVmx)
            {
                out_exit->vmx_exit = DecodeVmxExit(kVmxExitCpuid, 0ULL, 0ULL, static_cast<u32>(cursor_rip - start_rip));
            }
            else
            {
                out_exit->svm_exit = DecodeSvmExit(kSvmExitCpuid, 0ULL, cursor_rip);
            }
            return StepResult::Exit;
        }
        if (op2 == 0x0Bu)
        {
            *out_exit = VmmExitInfo{};
            out_exit->reason = VmmExitReason::Shutdown;
            out_exit->backend = vm.backend;
            out_exit->rip = start_rip;
            out_exit->fault_opcode = op2;
            if (vm.backend == VmmBackendKind::IntelVmx)
            {
                out_exit->vmx_exit = DecodeVmxExit(kVmxExitTripleFault, 0ULL, 0ULL, 0u);
            }
            else
            {
                out_exit->svm_exit = DecodeSvmExit(kSvmExitShutdown, 0ULL, start_rip);
            }
            return StepResult::Exit;
        }

        *out_exit = VmmExitInfo{};
        out_exit->reason = VmmExitReason::InternalError;
        out_exit->backend = vm.backend;
        out_exit->rip = start_rip;
        out_exit->fault_opcode = op2;
        return StepResult::Exit;
    }

    // 4. Short relative jump JMP rel8 (0xEB)
    if (opcode == 0xEBu)
    {
        u8 rel8 = 0u;
        if (!FetchGuestByte(vm, start_rip, &cursor_rip, &rel8, out_exit))
        {
            return StepResult::Exit;
        }
        vcpu.regs.rip = cursor_rip + SignExtend8(rel8);
        return StepResult::Continue;
    }

    // 5. MOV r8, imm8 (0xB0..0xB7)
    if (opcode >= 0xB0u && opcode <= 0xB7u)
    {
        u8 imm8 = 0u;
        if (!FetchGuestByte(vm, start_rip, &cursor_rip, &imm8, out_exit))
        {
            return StepResult::Exit;
        }
        const u8 reg_idx = static_cast<u8>((opcode - 0xB0u) | (rex_b ? 8u : 0u));
        WriteRegSized(vcpu.regs, reg_idx, 1u, has_rex, static_cast<u64>(imm8));
        vcpu.regs.rip = cursor_rip;
        return StepResult::Continue;
    }

    // 6. MOV r16/r32/r64, imm16/imm32/imm64 (0xB8..0xBF)
    if (opcode >= 0xB8u && opcode <= 0xBFu)
    {
        const u8 width = rex_w ? 8u : (op_size_16 ? 2u : 4u);
        u64 imm = 0ULL;
        if (!FetchGuestUnsigned(vm, start_rip, &cursor_rip, width, &imm, out_exit))
        {
            return StepResult::Exit;
        }
        const u8 reg_idx = static_cast<u8>((opcode - 0xB8u) | (rex_b ? 8u : 0u));
        WriteRegSized(vcpu.regs, reg_idx, width, has_rex, imm);
        vcpu.regs.rip = cursor_rip;
        return StepResult::Continue;
    }

    // 7. Port I/O: IN (0xE4/0xE5/0xEC/0xED) & OUT (0xE6/0xE7/0xEE/0xEF)
    if (opcode == 0xE4u || opcode == 0xE5u || opcode == 0xECu || opcode == 0xEDu || opcode == 0xE6u ||
        opcode == 0xE7u || opcode == 0xEEu || opcode == 0xEFu)
    {
        const bool is_in = (opcode == 0xE4u || opcode == 0xE5u || opcode == 0xECu || opcode == 0xEDu);
        const bool is_imm = (opcode == 0xE4u || opcode == 0xE5u || opcode == 0xE6u || opcode == 0xE7u);
        const bool is_byte = (opcode == 0xE4u || opcode == 0xE6u || opcode == 0xECu || opcode == 0xEEu);
        const u8 access_bytes = is_byte ? 1u : (op_size_16 ? 2u : 4u);

        u16 port = 0u;
        if (is_imm)
        {
            u8 imm_port = 0u;
            if (!FetchGuestByte(vm, start_rip, &cursor_rip, &imm_port, out_exit))
            {
                return StepResult::Exit;
            }
            port = static_cast<u16>(imm_port);
        }
        else
        {
            port = static_cast<u16>(vcpu.regs.rdx & 0xFFFFULL);
        }

        u32 io_data = 0u;
        if (!is_in)
        {
            const u64 mask = (access_bytes == 1u) ? 0xFFULL : ((access_bytes == 2u) ? 0xFFFFULL : 0xFFFFFFFFULL);
            io_data = static_cast<u32>(vcpu.regs.rax & mask);
        }
        else
        {
            vcpu.pending_io_in = true;
            vcpu.pending_io_bytes = access_bytes;
        }

        vcpu.regs.rip = cursor_rip;
        const u32 instr_len = static_cast<u32>(cursor_rip - start_rip);
        PopulateIoExit(vm, port, access_bytes, is_in, is_imm, io_data, instr_len, cursor_rip, out_exit);
        return StepResult::Exit;
    }

    // 8. MOV r/m, r (0x88/0x89), MOV r, r/m (0x8A/0x8B), MOV r/m, imm (0xC6/0xC7)
    if (opcode == 0x88u || opcode == 0x89u || opcode == 0x8Au || opcode == 0x8Bu || opcode == 0xC6u || opcode == 0xC7u)
    {
        const bool is_imm_mov = (opcode == 0xC6u || opcode == 0xC7u);
        const bool is_store = is_imm_mov || (opcode == 0x88u || opcode == 0x89u);
        const bool is_byte = (opcode == 0x88u || opcode == 0x8Au || opcode == 0xC6u);
        const u8 access_bytes = is_byte ? 1u : (rex_w ? 8u : (op_size_16 ? 2u : 4u));
        // C6/C7 immediates are imm8 / imm16 / imm32 only. REX.W widens the
        // store to 8 bytes but the immediate stays imm32 (sign-extended below),
        // and REX.W takes precedence over 0x66, so `66 48 C7` reads imm32 too.
        const u8 imm_width = is_imm_mov ? (is_byte ? 1u : (rex_w ? 4u : (op_size_16 ? 2u : 4u))) : 0u;

        u8 modrm = 0u;
        if (!FetchGuestByte(vm, start_rip, &cursor_rip, &modrm, out_exit))
        {
            return StepResult::Exit;
        }
        const u8 mod = static_cast<u8>((modrm >> 6u) & 0x3u);
        const u8 reg_low3 = static_cast<u8>((modrm >> 3u) & 0x7u);
        const u8 rm_low3 = static_cast<u8>(modrm & 0x7u);
        const u8 reg_idx = static_cast<u8>(reg_low3 | (rex_r ? 8u : 0u));
        const u8 rm_idx = static_cast<u8>(rm_low3 | (rex_b ? 8u : 0u));

        if (is_imm_mov && reg_low3 != 0u)
        {
            *out_exit = VmmExitInfo{};
            out_exit->reason = VmmExitReason::InternalError;
            out_exit->backend = vm.backend;
            out_exit->rip = start_rip;
            out_exit->fault_opcode = opcode;
            return StepResult::Exit;
        }

        bool is_mem = (mod != 3u);
        u64 ea_gpa = 0ULL;
        if (is_mem)
        {
            if (rm_low3 == 4u)
            {
                u8 sib = 0u;
                if (!FetchGuestByte(vm, start_rip, &cursor_rip, &sib, out_exit))
                {
                    return StepResult::Exit;
                }
                const u8 scale = static_cast<u8>((sib >> 6u) & 0x3u);
                const u8 idx_low3 = static_cast<u8>((sib >> 3u) & 0x7u);
                const u8 base_low3 = static_cast<u8>(sib & 0x7u);
                const u8 idx_reg = static_cast<u8>(idx_low3 | (rex_x ? 8u : 0u));
                const u8 base_reg = static_cast<u8>(base_low3 | (rex_b ? 8u : 0u));

                if (mod == 0u && base_low3 == 5u)
                {
                    u64 disp32 = 0ULL;
                    if (!FetchGuestUnsigned(vm, start_rip, &cursor_rip, 4u, &disp32, out_exit))
                    {
                        return StepResult::Exit;
                    }
                    ea_gpa = SignExtend32(static_cast<u32>(disp32));
                }
                else
                {
                    ea_gpa = GetGpr(vcpu.regs, base_reg);
                }

                if (idx_reg != 4u)
                {
                    ea_gpa += (GetGpr(vcpu.regs, idx_reg) << static_cast<u32>(scale));
                }

                if (mod == 1u)
                {
                    u8 disp8 = 0u;
                    if (!FetchGuestByte(vm, start_rip, &cursor_rip, &disp8, out_exit))
                    {
                        return StepResult::Exit;
                    }
                    ea_gpa += SignExtend8(disp8);
                }
                else if (mod == 2u)
                {
                    u64 disp32 = 0ULL;
                    if (!FetchGuestUnsigned(vm, start_rip, &cursor_rip, 4u, &disp32, out_exit))
                    {
                        return StepResult::Exit;
                    }
                    ea_gpa += SignExtend32(static_cast<u32>(disp32));
                }
            }
            else if (mod == 0u && rm_low3 == 5u)
            {
                u64 disp32 = 0ULL;
                if (!FetchGuestUnsigned(vm, start_rip, &cursor_rip, 4u, &disp32, out_exit))
                {
                    return StepResult::Exit;
                }
                const u64 next_rip_after_imm = cursor_rip + static_cast<u64>(imm_width);
                ea_gpa = next_rip_after_imm + SignExtend32(static_cast<u32>(disp32));
            }
            else
            {
                ea_gpa = GetGpr(vcpu.regs, rm_idx);
                if (mod == 1u)
                {
                    u8 disp8 = 0u;
                    if (!FetchGuestByte(vm, start_rip, &cursor_rip, &disp8, out_exit))
                    {
                        return StepResult::Exit;
                    }
                    ea_gpa += SignExtend8(disp8);
                }
                else if (mod == 2u)
                {
                    u64 disp32 = 0ULL;
                    if (!FetchGuestUnsigned(vm, start_rip, &cursor_rip, 4u, &disp32, out_exit))
                    {
                        return StepResult::Exit;
                    }
                    ea_gpa += SignExtend32(static_cast<u32>(disp32));
                }
            }
        }

        u64 imm_val = 0ULL;
        if (is_imm_mov)
        {
            if (!FetchGuestUnsigned(vm, start_rip, &cursor_rip, imm_width, &imm_val, out_exit))
            {
                return StepResult::Exit;
            }
            if (rex_w && imm_width == 4u)
            {
                imm_val = SignExtend32(static_cast<u32>(imm_val));
            }
        }

        if (!is_mem)
        {
            if (is_imm_mov)
            {
                WriteRegSized(vcpu.regs, rm_idx, access_bytes, has_rex, imm_val);
            }
            else if (is_store)
            {
                const u64 src_val = ReadRegSized(vcpu.regs, reg_idx, access_bytes, has_rex);
                WriteRegSized(vcpu.regs, rm_idx, access_bytes, has_rex, src_val);
            }
            else
            {
                const u64 src_val = ReadRegSized(vcpu.regs, rm_idx, access_bytes, has_rex);
                WriteRegSized(vcpu.regs, reg_idx, access_bytes, has_rex, src_val);
            }
            vcpu.regs.rip = cursor_rip;
            return StepResult::Continue;
        }

        if (is_store)
        {
            const u64 write_val = is_imm_mov ? imm_val : ReadRegSized(vcpu.regs, reg_idx, access_bytes, has_rex);
            return ExecuteGuestDataWrite(vm, vcpu_idx, ea_gpa, access_bytes, write_val, start_rip, cursor_rip,
                                         out_exit);
        }

        return ExecuteGuestDataRead(vm, vcpu_idx, ea_gpa, access_bytes, reg_idx, has_rex, start_rip, cursor_rip,
                                    out_exit);
    }

    // Unrecognized opcode -> InternalError VM-exit.
    *out_exit = VmmExitInfo{};
    out_exit->reason = VmmExitReason::InternalError;
    out_exit->backend = vm.backend;
    out_exit->rip = start_rip;
    out_exit->fault_opcode = opcode;
    return StepResult::Exit;
}

VmmStatus VmmManager::RunVcpu(u32 vcpu_handle, u32 max_steps, VmmExitInfo* out_exit)
{
    if (out_exit == nullptr || max_steps == 0u)
    {
        return VmmStatus::InvalidArg;
    }
    *out_exit = VmmExitInfo{};

    u32 vm_idx = 0u;
    u32 vcpu_idx = 0u;
    if (!ResolveVcpu(vcpu_handle, &vm_idx, &vcpu_idx))
    {
        return VmmStatus::InvalidHandle;
    }

    VmState& vm = vms_[vm_idx];
    VcpuState& vcpu = vm.vcpus[vcpu_idx];
    if (vcpu.pending_io_in || vcpu.pending_mmio_read)
    {
        return VmmStatus::InvalidState;
    }
    SyncVcpuArchState(vm, vm_idx, vcpu_idx);
    if (ValidateVcpuState(vm, vm_idx, vcpu_idx) != VmmStatus::Ok)
    {
        return VmmStatus::InvalidState;
    }

    for (u32 step = 0u; step < max_steps; ++step)
    {
        const StepResult res = StepOneInstruction(vm, vcpu_idx, out_exit);
        ++vcpu.total_steps;
        if (res == StepResult::Exit)
        {
            out_exit->steps_executed = step + 1u;
            SyncVcpuArchState(vm, vm_idx, vcpu_idx);
            return VmmStatus::Ok;
        }
    }

    *out_exit = VmmExitInfo{};
    out_exit->reason = VmmExitReason::StepLimit;
    out_exit->backend = vm.backend;
    out_exit->steps_executed = max_steps;
    out_exit->rip = vcpu.regs.rip;
    SyncVcpuArchState(vm, vm_idx, vcpu_idx);
    return VmmStatus::Ok;
}

VmmStatus VmmManager::CompleteIoIn(u32 vcpu_handle, u32 value)
{
    u32 vm_idx = 0u;
    u32 vcpu_idx = 0u;
    if (!ResolveVcpu(vcpu_handle, &vm_idx, &vcpu_idx))
    {
        return VmmStatus::InvalidHandle;
    }

    VmState& vm = vms_[vm_idx];
    VcpuState& vcpu = vm.vcpus[vcpu_idx];
    if (!vcpu.pending_io_in)
    {
        return VmmStatus::InvalidState;
    }

    WriteRegSized(vcpu.regs, 0u, vcpu.pending_io_bytes, false, static_cast<u64>(value));
    vcpu.pending_io_in = false;
    vcpu.pending_io_bytes = 0u;
    SyncVcpuArchState(vm, vm_idx, vcpu_idx);
    return VmmStatus::Ok;
}

VmmStatus VmmManager::CompleteMmioRead(u32 vcpu_handle, u64 value)
{
    u32 vm_idx = 0u;
    u32 vcpu_idx = 0u;
    if (!ResolveVcpu(vcpu_handle, &vm_idx, &vcpu_idx))
    {
        return VmmStatus::InvalidHandle;
    }

    VmState& vm = vms_[vm_idx];
    VcpuState& vcpu = vm.vcpus[vcpu_idx];
    if (!vcpu.pending_mmio_read)
    {
        return VmmStatus::InvalidState;
    }

    WriteRegSized(vcpu.regs, vcpu.pending_mmio_reg, vcpu.pending_mmio_bytes, vcpu.pending_mmio_has_rex, value);
    vcpu.pending_mmio_read = false;
    vcpu.pending_mmio_reg = 0u;
    vcpu.pending_mmio_bytes = 0u;
    vcpu.pending_mmio_has_rex = false;
    SyncVcpuArchState(vm, vm_idx, vcpu_idx);
    return VmmStatus::Ok;
}

// ---------------------------------------------------------------------------
// VmmManager — Diagnostics & Inspection
// ---------------------------------------------------------------------------

VmmStatus VmmManager::GetLastVmcsError(u32 vcpu_handle, VmcsValidationError* out_err) const
{
    if (out_err == nullptr)
    {
        return VmmStatus::InvalidArg;
    }
    u32 vm_idx = 0u;
    u32 vcpu_idx = 0u;
    if (!ResolveVcpu(vcpu_handle, &vm_idx, &vcpu_idx))
    {
        return VmmStatus::InvalidHandle;
    }
    *out_err = vms_[vm_idx].vcpus[vcpu_idx].last_vmcs_error;
    return VmmStatus::Ok;
}

VmmStatus VmmManager::GetLastVmcbError(u32 vcpu_handle, VmcbValidationError* out_err) const
{
    if (out_err == nullptr)
    {
        return VmmStatus::InvalidArg;
    }
    u32 vm_idx = 0u;
    u32 vcpu_idx = 0u;
    if (!ResolveVcpu(vcpu_handle, &vm_idx, &vcpu_idx))
    {
        return VmmStatus::InvalidHandle;
    }
    *out_err = vms_[vm_idx].vcpus[vcpu_idx].last_vmcb_error;
    return VmmStatus::Ok;
}

VmmStatus VmmManager::GetVmBackend(u32 vm_handle, VmmBackendKind* out_backend) const
{
    if (out_backend == nullptr)
    {
        return VmmStatus::InvalidArg;
    }
    u32 vm_idx = 0u;
    if (!ResolveVm(vm_handle, &vm_idx))
    {
        return VmmStatus::InvalidHandle;
    }
    *out_backend = vms_[vm_idx].backend;
    return VmmStatus::Ok;
}

VmmStatus VmmManager::TranslateGuestAddress(u32 vm_handle, u64 gpa, u8 access_rwx, u64* out_hpa, u64* out_fault_bits)
{
    u32 vm_idx = 0u;
    if (!ResolveVm(vm_handle, &vm_idx))
    {
        return VmmStatus::InvalidHandle;
    }
    const EptStatus st = vms_[vm_idx].mapper.TranslateGpa(gpa, access_rwx, out_hpa, out_fault_bits);
    if (st == EptStatus::PermissionDenied)
    {
        return VmmStatus::InvalidPerms;
    }
    return MapEptStatus(st);
}

u32 VmmManager::ActiveVmCount() const
{
    if (!initialized_)
    {
        return 0u;
    }
    u32 count = 0u;
    for (u32 i = 0u; i < kVmmMaxVms; ++i)
    {
        if (vms_[i].active)
        {
            ++count;
        }
    }
    return count;
}

u32 VmmManager::EptPoolUsedPages() const
{
    if (!initialized_)
    {
        return 0u;
    }
    return ept_pool_.UsedCount();
}

u32 VmmManager::EptPoolFreePages() const
{
    if (!initialized_)
    {
        return static_cast<u32>(kEptMaxPoolPages);
    }
    return ept_pool_.FreeCount();
}

// ---------------------------------------------------------------------------
// Boot Self-Test
// ---------------------------------------------------------------------------

void VmmDeviceSelfTest()
{
    g_selftest_vmm.Reset();

    if (!SelfTestIntelVmxLifecycleAndBoot())
    {
        g_selftest_vmm.Reset();
        EmitSelfTestFail("vmx-lifecycle-boot");
        return;
    }

    if (!SelfTestAmdSvmGuestAndNpt())
    {
        g_selftest_vmm.Reset();
        EmitSelfTestFail("svm-lifecycle-npt");
        return;
    }

    g_selftest_vmm.Reset();
    arch::SerialWrite("[vmm-device-selftest] PASS (vmx+svm lifecycle+aba+wx+guest-boot+ept-fault)\n");
}

} // namespace duetos::virt
