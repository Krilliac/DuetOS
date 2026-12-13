#pragma once

#include "util/types.h"
#include "virt/ept_npt.h"
#include "virt/vmx_svm.h"

/*
 * DuetOS — `/dev/kvm`-Style VMM VM/vCPU Lifecycle & Flat Guest Boot Harness.
 *
 * Pure freestanding C++23 (ZERO inline asm, ZERO std::, ZERO heap allocation,
 * ZERO floating point). Builds on Wave 20 `duetos::virt` (`vmx_svm.{h,cpp}`
 * and `ept_npt.{h,cpp}`) to provide:
 *
 *   1. Bounded VMM registry (`VmmManager`) with generation-tagged VM & vCPU
 *      handles (`kVmmMaxVms = 4`, `kVmmMaxVcpusPerVm = 4`,
 *      `kVmmMaxMemSlots = 8`, `kVmmGuestRamBytes = 64 * 1024`).
 *   2. `/dev/kvm`-equivalent lifecycle and configuration ioctls:
 *      - `CreateVm` / `DestroyVm` (ABA-safe generation-tagged handles)
 *      - `CreateVcpu` (Intel VMX shadow VMCS or AMD SVM 4 KiB VMCB)
 *      - `SetUserMemoryRegion` (page alignment, non-overlap, canonical GPA
 *        bounds, W^X enforcement, 4 KiB mapping through `EptNptMapper`)
 *      - `GetRegs` / `SetRegs` (`RAX..R15`, `RIP`, `RSP`, `RFLAGS`)
 *      - `GetSregs` / `SetSregs` (`CR0/CR3/CR4/EFER/CS/GDTR/IDTR` validated
 *        against Wave 20 `ValidateVmcsEntry` / `VmcbValidate`)
 *   3. Flat guest binary loader (`LoadFlatGuestBinary`) + synthetic x86-64
 *      instruction interpreter & exit forwarding loop (`RunVcpu`) over real
 *      `EptNptMapper::TranslateGpa` walks, propagating `EptViolation`,
 *      `IoOut`/`IoIn`, `MmioWrite`/`MmioRead`, `Cpuid`, `Hlt`, `StepLimit`,
 *      `Shutdown`, and `InternalError`.
 *
 * Stack-frame discipline: `VmmManager` embeds an `EptPagePool` (256 KiB),
 * per-VM guest RAM arenas (4 x 64 KiB), and 4 KiB-aligned VMCBs (16 x 4 KiB),
 * so it MUST live in static BSS or caller-owned static storage — NEVER on a
 * kernel or host stack.
 */

namespace duetos::virt
{

// ---------------------------------------------------------------------------
// Capacity, geometry, and sentinel constants
// ---------------------------------------------------------------------------

inline constexpr u32 kVmmMaxVms = 4u;
inline constexpr u32 kVmmMaxVcpusPerVm = 4u;
inline constexpr u32 kVmmMaxMemSlots = 8u;
inline constexpr usize kVmmGuestRamBytes = 64u * 1024u;
inline constexpr u32 kVmmGuestRamPages = static_cast<u32>(kVmmGuestRamBytes / kEptPageSize);

inline constexpr u32 kVmmInvalidHandle = 0u;
inline constexpr u64 kVmmMaxCanonicalGpa = 1ULL << 47;
inline constexpr u64 kVmmDefaultMmioBase = 0xFEC00000ULL;
inline constexpr u64 kVmmDefaultMmioLimit = 0x100000000ULL;

// ---------------------------------------------------------------------------
// Backend kind, status codes, and ioctl payloads
// ---------------------------------------------------------------------------

enum class VmmBackendKind : u8
{
    IntelVmx = 0u,
    AmdSvm = 1u,
};

enum class VmmStatus : u8
{
    Ok = 0u,
    InvalidArg,
    InvalidHandle,
    LimitReached,
    Misaligned,
    OutOfRange,
    Overlap,
    WxViolation,
    InvalidPerms,
    InvalidState,
    OutOfMemory,
    NotMapped,
    InternalError,
};

struct VmmMemoryRegion
{
    u32 slot = 0u;
    u8 perms_rwx = kEptPermRw;
    EptMemType mem_type = EptMemType::WriteBack;
    bool is_mmio = false;
    u64 guest_phys_addr = 0ULL;
    u64 memory_size = 0ULL;
    u8* host_backing = nullptr; // Optional caller-owned slice (>= memory_size); nullptr carves VM built-in RAM
};

struct VmmRegs
{
    u64 rax = 0ULL;
    u64 rbx = 0ULL;
    u64 rcx = 0ULL;
    u64 rdx = 0ULL;
    u64 rsi = 0ULL;
    u64 rdi = 0ULL;
    u64 rbp = 0ULL;
    u64 rsp = 0ULL;
    u64 r8 = 0ULL;
    u64 r9 = 0ULL;
    u64 r10 = 0ULL;
    u64 r11 = 0ULL;
    u64 r12 = 0ULL;
    u64 r13 = 0ULL;
    u64 r14 = 0ULL;
    u64 r15 = 0ULL;
    u64 rip = 0ULL;
    u64 rflags = kRflagsFixed1;
};

struct VmmSegment
{
    u16 selector = 0u;
    u32 limit = 0u;
    u64 base = 0ULL;
    u32 access_rights = 0u;
};

struct VmmDescriptorTable
{
    u64 base = 0ULL;
    u16 limit = 0u;
};

struct VmmSregs
{
    u64 cr0 = 0ULL;
    u64 cr3 = 0ULL;
    u64 cr4 = 0ULL;
    u64 efer = 0ULL;
    VmmSegment cs{};
    VmmDescriptorTable gdtr{};
    VmmDescriptorTable idtr{};
};

// ---------------------------------------------------------------------------
// VM-Exit reporting structures
// ---------------------------------------------------------------------------

enum class VmmExitReason : u8
{
    None = 0u,
    Hlt,
    IoOut,
    IoIn,
    MmioWrite,
    MmioRead,
    Cpuid,
    EptViolation,
    StepLimit,
    Shutdown,
    InternalError,
};

struct VmmIoExit
{
    u16 port = 0u;
    u8 access_bytes = 0u; // 1, 2, or 4
    bool is_in = false;
    bool is_imm = false;
    u32 data = 0u;
};

struct VmmMmioExit
{
    u64 gpa = 0ULL;
    u8 access_bytes = 0u; // 1, 2, 4, or 8
    bool is_write = false;
    u8 dest_reg = 0u;
    u64 data = 0u;
};

struct VmmCpuidExit
{
    u32 leaf = 0u;
    u32 subleaf = 0u;
};

struct VmmEptViolationExit
{
    u64 gpa = 0ULL;
    u64 fault_bits = 0ULL;
    bool read = false;
    bool write = false;
    bool exec = false;
    bool present = false;
};

struct VmmExitInfo
{
    VmmExitReason reason = VmmExitReason::None;
    VmmBackendKind backend = VmmBackendKind::IntelVmx;
    u32 steps_executed = 0u;
    u64 rip = 0ULL;
    u8 fault_opcode = 0u;
    VmmIoExit io{};
    VmmMmioExit mmio{};
    VmmCpuidExit cpuid{};
    VmmEptViolationExit ept{};
    VmxDecodedExit vmx_exit{};
    SvmDecodedExit svm_exit{};
};

// ---------------------------------------------------------------------------
// Bounded VMM Manager (keep in static BSS / caller storage, NEVER on stack)
// ---------------------------------------------------------------------------

#if defined(_MSC_VER) && !defined(__clang__)
#pragma warning(push)
#pragma warning(disable : 4324)
#endif

class VmmManager
{
  public:
    VmmManager() = default;

    /// Reset the entire VMM registry, freeing all EPT/NPT tables and clearing
    /// all VMs, vCPUs, memory slots, and built-in guest RAM arenas.
    void Reset();

    /// Create a VM backed by Intel VMX (EPT) or AMD SVM (NPT) and return its
    /// generation-tagged handle.
    VmmStatus CreateVm(VmmBackendKind backend, u32* out_vm_handle);

    /// Destroy a VM, invalidating its handle and all child vCPU handles (ABA-safe)
    /// and releasing all EPT/NPT page tables back to the backing pool.
    VmmStatus DestroyVm(u32 vm_handle);

    /// Create a vCPU belonging to `vm_handle` initialized in a valid 64-bit
    /// IA-32e state (shadow VMCS for Intel VMX, 4 KiB VMCB for AMD SVM).
    VmmStatus CreateVcpu(u32 vm_handle, u32* out_vcpu_handle);

    /// Configure or delete (`memory_size == 0` on an active slot) a guest
    /// physical memory slot. Validates 4 KiB alignment, canonical GPA bounds,
    /// non-overlap, and W^X permissions, then maps 4 KiB pages through
    /// `EptNptMapper`. Reconfiguring an active built-in RAM slot keeps its
    /// first min(old, new) bytes and zeroes only a grown tail; a new slot
    /// carved from built-in RAM starts zeroed.
    VmmStatus SetUserMemoryRegion(u32 vm_handle, const VmmMemoryRegion& slot);

    /// Read or update general-purpose registers (`RAX..R15`, `RIP`, `RSP`, `RFLAGS`).
    /// `SetRegs` validates canonical `RIP`/`RSP` and `RFLAGS` via Wave 20 VMCS/VMCB checks.
    VmmStatus GetRegs(u32 vcpu_handle, VmmRegs* out_regs) const;
    VmmStatus SetRegs(u32 vcpu_handle, const VmmRegs& regs);

    /// Read or update system registers (`CR0/CR3/CR4/EFER/CS/GDTR/IDTR`).
    /// `SetSregs` validates against Wave 20 `ValidateVmcsEntry` / `VmcbValidate`.
    VmmStatus GetSregs(u32 vcpu_handle, VmmSregs* out_sregs) const;
    VmmStatus SetSregs(u32 vcpu_handle, const VmmSregs& sregs);

    /// Load a flat guest binary image into EPT/NPT-mapped guest RAM starting at
    /// `load_gpa`. Transactional: validates every target page before copying.
    VmmStatus LoadFlatGuestBinary(u32 vm_handle, u64 load_gpa, const u8* image, usize image_size);

    /// Host-side guest RAM inspection through `EptNptMapper::TranslateGpa`.
    VmmStatus ReadGuestMemory(u32 vm_handle, u64 gpa, u8* out_buf, usize len);

    /// Execute up to `max_steps` guest instructions via the synthetic x86-64
    /// boot harness over `EptNptMapper::TranslateGpa`, returning on the first
    /// VM-exit (`IoOut`/`IoIn`/`MmioWrite`/`MmioRead`/`Cpuid`/`Hlt`/
    /// `EptViolation`/`Shutdown`/`InternalError`) or `StepLimit` preemption.
    VmmStatus RunVcpu(u32 vcpu_handle, u32 max_steps, VmmExitInfo* out_exit);

    /// Supply the host-emulated return value for a pending `IoIn` or `MmioRead` exit.
    VmmStatus CompleteIoIn(u32 vcpu_handle, u32 value);
    VmmStatus CompleteMmioRead(u32 vcpu_handle, u64 value);

    /// Diagnostics & inspection helpers.
    VmmStatus GetLastVmcsError(u32 vcpu_handle, VmcsValidationError* out_err) const;
    VmmStatus GetLastVmcbError(u32 vcpu_handle, VmcbValidationError* out_err) const;
    VmmStatus GetVmBackend(u32 vm_handle, VmmBackendKind* out_backend) const;
    VmmStatus TranslateGuestAddress(u32 vm_handle, u64 gpa, u8 access_rwx, u64* out_hpa, u64* out_fault_bits);

    u32 ActiveVmCount() const;
    u32 EptPoolUsedPages() const;
    u32 EptPoolFreePages() const;

  private:
    struct MemSlot
    {
        bool active = false;
        bool is_mmio = false;
        bool uses_builtin_ram = false;
        u8 perms_rwx = kEptPermNone;
        EptMemType mem_type = EptMemType::WriteBack;
        u16 builtin_start_page = 0u;
        u16 builtin_page_count = 0u;
        u64 guest_phys_addr = 0ULL;
        u64 memory_size = 0ULL;
        u64 hpa_base = 0ULL;
        u8* host_backing = nullptr;
    };

    struct VcpuState
    {
        bool active = false;
        bool pending_io_in = false;
        bool pending_mmio_read = false;
        bool pending_mmio_has_rex = false;
        u8 pending_io_bytes = 0u;
        u8 pending_mmio_reg = 0u;
        u8 pending_mmio_bytes = 0u;
        u32 generation = 0u;
        u32 vm_generation = 0u;
        u64 total_steps = 0ULL;
        VmmRegs regs{};
        VmmSregs sregs{};
        VmcsShadowState vmcs{};
        VmcsValidationError last_vmcs_error = VmcsValidationError::Ok;
        VmcbValidationError last_vmcb_error = VmcbValidationError::Ok;
    };

    struct VmState
    {
        bool active = false;
        VmmBackendKind backend = VmmBackendKind::IntelVmx;
        u32 generation = 0u;
        u32 builtin_ram_bitmap = 0u;
        EptNptMapper mapper{};
        MemSlot slots[kVmmMaxMemSlots]{};
        VcpuState vcpus[kVmmMaxVcpusPerVm]{};
        u8 builtin_ram[kVmmGuestRamBytes]{};
    };

    enum class StepResult : u8
    {
        Continue = 0u,
        Exit,
    };

    void EnsureInitialized();
    bool ResolveVm(u32 vm_handle, u32* out_vm_idx) const;
    bool ResolveVcpu(u32 vcpu_handle, u32* out_vm_idx, u32* out_vcpu_idx) const;

    u8* ResolveHpaToHost(VmState& vm, u64 hpa) const;
    bool IsMmioRange(const VmState& vm, u64 gpa, usize size) const;

    void SyncVcpuArchState(const VmState& vm, u32 vm_idx, u32 vcpu_idx);
    VmmStatus ValidateVcpuState(const VmState& vm, u32 vm_idx, u32 vcpu_idx);

    void PopulateEptViolationExit(const VmState& vm, u64 fault_gpa, u64 fault_bits, u8 access_rwx, bool present,
                                  u64 fault_rip, VmmExitInfo* out_exit) const;
    void PopulateIoExit(const VmState& vm, u16 port, u8 access_bytes, bool is_in, bool is_imm, u32 data, u32 instr_len,
                        u64 next_rip, VmmExitInfo* out_exit) const;
    void PopulateMmioExit(const VmState& vm, u64 gpa, u8 access_bytes, bool is_write, u8 dest_reg, u64 data,
                          u64 next_rip, VmmExitInfo* out_exit) const;

    bool FetchGuestByte(VmState& vm, u64 start_rip, u64* cursor_rip, u8* out_byte, VmmExitInfo* out_exit);
    bool FetchGuestUnsigned(VmState& vm, u64 start_rip, u64* cursor_rip, u8 width, u64* out_val, VmmExitInfo* out_exit);

    StepResult ExecuteGuestDataWrite(VmState& vm, u32 vcpu_idx, u64 gpa, u8 access_bytes, u64 value, u64 start_rip,
                                     u64 next_rip, VmmExitInfo* out_exit);
    StepResult ExecuteGuestDataRead(VmState& vm, u32 vcpu_idx, u64 gpa, u8 access_bytes, u8 dest_reg, bool has_rex,
                                    u64 start_rip, u64 next_rip, VmmExitInfo* out_exit);
    StepResult StepOneInstruction(VmState& vm, u32 vcpu_idx, VmmExitInfo* out_exit);

    EptPagePool ept_pool_{};
    Vmcb vmcbs_[kVmmMaxVms][kVmmMaxVcpusPerVm]{};
    VmState vms_[kVmmMaxVms]{};
    bool initialized_ = false;
};

#if defined(_MSC_VER) && !defined(__clang__)
#pragma warning(pop)
#endif

// ---------------------------------------------------------------------------
// Boot Self-Test
// ---------------------------------------------------------------------------

/// Exercise Intel VMX & AMD SVM VM/vCPU lifecycle, generation-handle ABA
/// rejection, W^X & overlap checks, flat guest binary boot (`OUT 0xE9` +
/// MMIO write + `CPUID` + `HLT`), and EPT/NPT permission fault trapping.
/// Emits a single-line `[vmm-device-selftest] PASS (...)` or `FAIL (...)` +
/// `KBP_PROBE_V(ProbeId::kBootSelftestFail, 0x210Cu)`.
void VmmDeviceSelfTest();

} // namespace duetos::virt
