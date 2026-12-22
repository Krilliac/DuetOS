// WHP partition + virtual-processor lifecycle, thin RAII over the
// Windows Hypervisor Platform C API. No DuetOS specifics here — this
// is a reusable hypervisor handle.
#pragma once

#include <windows.h>
#include <WinHvPlatform.h>

#include <cstdint>
#include <stdexcept>
#include <string>

namespace duetos::vmm
{

// Throws std::runtime_error with a decoded message on FAILED(hr).
void ThrowIfFailed(HRESULT hr, const char* what);

// Returns true iff the Windows hypervisor is present and WHP is usable.
// Call before constructing a Partition so the failure is a clean
// diagnostic, not a deep WHvCreatePartition error.
bool HypervisorPresent();

// Which WinHvPlatform virtual-PCI (device assignment) entry points the
// running host's WinHvPlatform.dll exports. Resolved by name at runtime so
// the VMM keeps building against SDKs that predate the vPCI declarations,
// and so the answer reflects the host OS, not the build machine's SDK.
// Route B of docs/handoff/deep-pass-2026-12-10-handoff.md section 4.
struct VpciSupport
{
    bool createDevice = false;     // WHvCreateVpciDevice
    bool deleteDevice = false;     // WHvDeleteVpciDevice
    bool allocateResource = false; // WHvAllocateVpciResource
    bool mapMmioRanges = false;    // WHvMapVpciDeviceMmioRanges
    bool interruptTarget = false;  // WHvGetVpciDeviceInterruptTarget
    bool mapInterrupt = false;     // WHvMapVpciDeviceInterrupt
    bool setPowerState = false;    // WHvSetVpciDevicePowerState

    bool Complete() const
    {
        return createDevice && deleteDevice && allocateResource && mapMmioRanges && interruptTarget && mapInterrupt &&
               setPowerState;
    }
};

// Never throws; an unloadable WinHvPlatform.dll reports every field false.
VpciSupport ProbeVpciSupport();

class Partition
{
  public:
    // Creates + sets up a partition with `cpuCount` vCPUs and the
    // local-APIC emulation mode required for timer/IRQ delivery. The
    // guest-visible CPU contract advertises CPUID hypervisor presence so
    // the kernel does not execute bare-metal-only telemetry MSRs.
    // #DB/#BP stay with the guest until SetDebugExits(true).
    explicit Partition(uint32_t cpuCount);
    ~Partition();

    Partition(const Partition&) = delete;
    Partition& operator=(const Partition&) = delete;

    WHV_PARTITION_HANDLE handle() const { return m_handle; }

    // Maps `bytes` of host memory at `hostBase` into the guest physical
    // address space at `gpa`, read/write/execute.
    void MapGpaRange(void* hostBase, uint64_t gpa, uint64_t bytes);

    // Register get/set for vCPU 0 (single-vCPU v0; index is explicit so
    // SMP slices can widen it without an API change).
    void GetRegisters(uint32_t vp, const WHV_REGISTER_NAME* names, uint32_t count, WHV_REGISTER_VALUE* out) const;
    void SetRegisters(uint32_t vp, const WHV_REGISTER_NAME* names, uint32_t count, const WHV_REGISTER_VALUE* in);

    // Runs vCPU `vp` until the next exit. Caller dispatches on
    // exit.ExitReason.
    WHV_RUN_VP_EXIT_CONTEXT Run(uint32_t vp);

    // Whether #DB/#BP raise Exception exits, so that a debugger can own
    // them. Off, the kernel's own int3-based probes trap into the kernel,
    // not the VMM. Call only on the vCPU thread, between two runs.
    void SetDebugExits(bool on);

    // Single step: the next instruction raises #DB (RFLAGS.TF).
    void SetTrapFlag(uint32_t vp, bool on);

    // Give a #BP or #DB exit back to the guest: its own handler runs on the
    // next run. A #BP handler returns behind the int3 that raised it. `dr6`
    // is the exit's ExceptionParameter.
    void DeliverGuestInt3(uint32_t vp, const WHV_VP_EXIT_CONTEXT& exit);
    void DeliverGuestDebugTrap(uint32_t vp, uint64_t dr6);

    // Asks WHP to make a thread-safe out-of-band run cancellation so
    // the host can break a guest that wedged with interrupts off.
    void CancelRun(uint32_t vp);

    // Injects an interrupt via the emulated LAPIC (xApic mode). Used
    // for IOAPIC-routed lines (serial IRQ4, PIT-ch0 IRQ0). The LAPIC
    // timer itself is delivered by WHP's own emulation.
    void RequestInterrupt(uint32_t vector, uint32_t destApicId, bool levelTriggered);

    // General-purpose register access by x86 encoding index
    // (0=RAX,1=RCX,2=RDX,3=RBX,4=RSP,5=RBP,6=RSI,7=RDI,8..15=R8..R15).
    // Used by the MMIO instruction emulator.
    uint64_t GetGpr(uint32_t vp, uint32_t idx) const;
    void SetGpr(uint32_t vp, uint32_t idx, uint64_t value);
    uint64_t GetRip(uint32_t vp) const;
    void SetRip(uint32_t vp, uint64_t rip);

    // CR0.PG. boot.S starts with it off.
    bool PagingOn(uint32_t vp) const;

    // Walks the vCPU's active page tables. Returns true and sets
    // `gpa` (page offset preserved) on success; false if the GVA is
    // not mapped — used by the GDB stub's m/M packets.
    bool TranslateGva(uint32_t vp, uint64_t gva, uint64_t& gpa) const;

  private:
    WHV_PARTITION_HANDLE m_handle = nullptr;
    uint32_t m_cpuCount = 0;
    bool m_debugExits = false;
};

} // namespace duetos::vmm
