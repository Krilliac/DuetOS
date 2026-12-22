#include "whp.h"

#include <cstdio>

#include "processor_contract.h"

namespace duetos::vmm
{

void ThrowIfFailed(HRESULT hr, const char* what)
{
    if (SUCCEEDED(hr))
    {
        return;
    }
    char buf[256];
    std::snprintf(buf, sizeof(buf), "%s failed: hr=0x%08lX", what, static_cast<unsigned long>(hr));
    throw std::runtime_error(buf);
}

bool HypervisorPresent()
{
    BOOL present = FALSE;
    UINT32 written = 0;
    HRESULT hr = WHvGetCapability(WHvCapabilityCodeHypervisorPresent, &present, sizeof(present), &written);
    return SUCCEEDED(hr) && written == sizeof(present) && present;
}

// Route B evidence only: reports whether the host's WinHvPlatform.dll
// exports the vPCI entry points. Nothing in duetos-vmm calls them; the
// missing PCI bus / device assignment is recorded by the single GAP in
// Vmm::HandleIoPort (vmm.cpp).
VpciSupport ProbeVpciSupport()
{
    VpciSupport s;
    HMODULE dll = LoadLibraryExW(L"WinHvPlatform.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (dll == nullptr)
    {
        return s;
    }
    auto has = [dll](const char* name) { return GetProcAddress(dll, name) != nullptr; };
    s.createDevice = has("WHvCreateVpciDevice");
    s.deleteDevice = has("WHvDeleteVpciDevice");
    s.allocateResource = has("WHvAllocateVpciResource");
    s.mapMmioRanges = has("WHvMapVpciDeviceMmioRanges");
    s.interruptTarget = has("WHvGetVpciDeviceInterruptTarget");
    s.mapInterrupt = has("WHvMapVpciDeviceInterrupt");
    s.setPowerState = has("WHvSetVpciDevicePowerState");
    FreeLibrary(dll);
    return s;
}

Partition::Partition(uint32_t cpuCount) : m_cpuCount(cpuCount)
{
    ThrowIfFailed(WHvCreatePartition(&m_handle), "WHvCreatePartition");

    WHV_PARTITION_PROPERTY prop = {};
    prop.ProcessorCount = cpuCount;
    ThrowIfFailed(WHvSetPartitionProperty(m_handle, WHvPartitionPropertyCodeProcessorCount, &prop, sizeof(prop)),
                  "SetPartitionProperty(ProcessorCount)");

    // Advertise the virtualization boundary before the partition is set up.
    // Without this, WHP exposes the host CPU vendor/features but leaves
    // CPUID.1.ECX[31] clear. DuetOS then believes it is on bare metal and
    // probes host telemetry MSRs such as RAPL, which this partition does not
    // expose and which terminate the VP with an unrecoverable exception.
    const auto syntheticFeatures = MakeSyntheticProcessorFeatures();
    ThrowIfFailed(WHvSetPartitionProperty(m_handle, WHvPartitionPropertyCodeSyntheticProcessorFeaturesBanks,
                                          &syntheticFeatures, sizeof(syntheticFeatures)),
                  "SetPartitionProperty(SyntheticProcessorFeaturesBanks)");

    // Allowed here, before setup; which vectors exit is the bitmap, which can
    // change later (SetDebugExits) and starts empty.
    WHV_PARTITION_PROPERTY ex = {};
    ex.ExtendedVmExits.ExceptionExit = 1;
    ThrowIfFailed(WHvSetPartitionProperty(m_handle, WHvPartitionPropertyCodeExtendedVmExits, &ex, sizeof(ex)),
                  "SetPartitionProperty(ExtendedVmExits)");

    // Built-in xAPIC emulation: needed so the guest's LAPIC timer / IPI
    // path works without us emulating the whole APIC by hand. Slice 2
    // builds the timer on top of this.
    WHV_PARTITION_PROPERTY apic = {};
    apic.LocalApicEmulationMode = WHvX64LocalApicEmulationModeXApic;
    ThrowIfFailed(
        WHvSetPartitionProperty(m_handle, WHvPartitionPropertyCodeLocalApicEmulationMode, &apic, sizeof(apic)),
        "SetPartitionProperty(LocalApicEmulationMode)");

    ThrowIfFailed(WHvSetupPartition(m_handle), "WHvSetupPartition");

    for (uint32_t i = 0; i < cpuCount; ++i)
    {
        ThrowIfFailed(WHvCreateVirtualProcessor(m_handle, i, 0), "WHvCreateVirtualProcessor");
    }
}

Partition::~Partition()
{
    if (m_handle == nullptr)
    {
        return;
    }
    for (uint32_t i = 0; i < m_cpuCount; ++i)
    {
        WHvDeleteVirtualProcessor(m_handle, i);
    }
    WHvDeletePartition(m_handle);
}

void Partition::MapGpaRange(void* hostBase, uint64_t gpa, uint64_t bytes)
{
    const auto flags = static_cast<WHV_MAP_GPA_RANGE_FLAGS>(WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite |
                                                            WHvMapGpaRangeFlagExecute);
    ThrowIfFailed(WHvMapGpaRange(m_handle, hostBase, gpa, bytes, flags), "WHvMapGpaRange");
}

void Partition::GetRegisters(uint32_t vp, const WHV_REGISTER_NAME* names, uint32_t count, WHV_REGISTER_VALUE* out) const
{
    ThrowIfFailed(WHvGetVirtualProcessorRegisters(m_handle, vp, names, count, out), "WHvGetVirtualProcessorRegisters");
}

void Partition::SetRegisters(uint32_t vp, const WHV_REGISTER_NAME* names, uint32_t count, const WHV_REGISTER_VALUE* in)
{
    ThrowIfFailed(WHvSetVirtualProcessorRegisters(m_handle, vp, names, count, in), "WHvSetVirtualProcessorRegisters");
}

WHV_RUN_VP_EXIT_CONTEXT Partition::Run(uint32_t vp)
{
    WHV_RUN_VP_EXIT_CONTEXT exit = {};
    ThrowIfFailed(WHvRunVirtualProcessor(m_handle, vp, &exit, sizeof(exit)), "WHvRunVirtualProcessor");
    return exit;
}

void Partition::SetDebugExits(bool on)
{
    if (on == m_debugExits)
    {
        return;
    }
    WHV_PARTITION_PROPERTY bm = {};
    bm.ExceptionExitBitmap = on ? (1u << 1) | (1u << 3) : 0; // #DB (single-step), #BP (int3)
    ThrowIfFailed(WHvSetPartitionProperty(m_handle, WHvPartitionPropertyCodeExceptionExitBitmap, &bm, sizeof(bm)),
                  "SetPartitionProperty(ExceptionExitBitmap)");
    m_debugExits = on;
}

void Partition::SetTrapFlag(uint32_t vp, bool on)
{
    constexpr uint64_t kTrapFlag = 1ull << 8;
    const WHV_REGISTER_NAME n = WHvX64RegisterRflags;
    WHV_REGISTER_VALUE v = {};
    GetRegisters(vp, &n, 1, &v);
    v.Reg64 = on ? (v.Reg64 | kTrapFlag) : (v.Reg64 & ~kTrapFlag);
    SetRegisters(vp, &n, 1, &v);
}

void Partition::DeliverGuestInt3(uint32_t vp, const WHV_VP_EXIT_CONTEXT& exit)
{
    // The exit leaves RIP at the int3. Delivered as a software interrupt,
    // the CPU itself pushes the address behind it, as for the instruction.
    // WHP refuses to run a vCPU with a pending #BP *exception*. The type is
    // missing in WHV_X64_PENDING_INTERRUPTION_TYPE; the number is the one in
    // the hypervisor's Top Level Functional Specification.
    constexpr uint32_t kPendingSoftwareInterrupt = 4;
    const WHV_REGISTER_NAME n = WHvRegisterPendingInterruption;
    WHV_REGISTER_VALUE v = {};
    v.PendingInterruption.InterruptionPending = 1;
    v.PendingInterruption.InterruptionType = kPendingSoftwareInterrupt;
    v.PendingInterruption.InstructionLength = exit.InstructionLength;
    v.PendingInterruption.InterruptionVector = WHvX64ExceptionTypeBreakpointTrap;
    SetRegisters(vp, &n, 1, &v);
}

void Partition::DeliverGuestDebugTrap(uint32_t vp, uint64_t dr6)
{
    const WHV_REGISTER_NAME n = WHvRegisterPendingEvent;
    WHV_REGISTER_VALUE v = {};
    v.ExceptionEvent.EventPending = 1;
    v.ExceptionEvent.EventType = WHvX64PendingEventException;
    v.ExceptionEvent.Vector = WHvX64ExceptionTypeDebugTrapOrFault;
    v.ExceptionEvent.ExceptionParameter = dr6;
    SetRegisters(vp, &n, 1, &v);
}

void Partition::CancelRun(uint32_t vp)
{
    WHvCancelRunVirtualProcessor(m_handle, vp, 0);
}

void Partition::RequestInterrupt(uint32_t vector, uint32_t destApicId, bool levelTriggered)
{
    WHV_INTERRUPT_CONTROL ic = {};
    ic.Type = WHvX64InterruptTypeFixed;
    ic.DestinationMode = WHvX64InterruptDestinationModePhysical;
    ic.TriggerMode = levelTriggered ? WHvX64InterruptTriggerModeLevel : WHvX64InterruptTriggerModeEdge;
    ic.Destination = destApicId;
    ic.Vector = vector;
    ThrowIfFailed(WHvRequestInterrupt(m_handle, &ic, sizeof(ic)), "WHvRequestInterrupt");
}

namespace
{
// x86 GPR encoding order -> WHP register name.
constexpr WHV_REGISTER_NAME kGpr[16] = {WHvX64RegisterRax, WHvX64RegisterRcx, WHvX64RegisterRdx, WHvX64RegisterRbx,
                                        WHvX64RegisterRsp, WHvX64RegisterRbp, WHvX64RegisterRsi, WHvX64RegisterRdi,
                                        WHvX64RegisterR8,  WHvX64RegisterR9,  WHvX64RegisterR10, WHvX64RegisterR11,
                                        WHvX64RegisterR12, WHvX64RegisterR13, WHvX64RegisterR14, WHvX64RegisterR15};
} // namespace

uint64_t Partition::GetGpr(uint32_t vp, uint32_t idx) const
{
    WHV_REGISTER_VALUE v = {};
    GetRegisters(vp, &kGpr[idx & 15], 1, &v);
    return v.Reg64;
}

void Partition::SetGpr(uint32_t vp, uint32_t idx, uint64_t value)
{
    WHV_REGISTER_VALUE v = {};
    v.Reg64 = value;
    SetRegisters(vp, &kGpr[idx & 15], 1, &v);
}

uint64_t Partition::GetRip(uint32_t vp) const
{
    WHV_REGISTER_NAME n = WHvX64RegisterRip;
    WHV_REGISTER_VALUE v = {};
    GetRegisters(vp, &n, 1, &v);
    return v.Reg64;
}

void Partition::SetRip(uint32_t vp, uint64_t rip)
{
    WHV_REGISTER_NAME n = WHvX64RegisterRip;
    WHV_REGISTER_VALUE v = {};
    v.Reg64 = rip;
    SetRegisters(vp, &n, 1, &v);
}

bool Partition::PagingOn(uint32_t vp) const
{
    const WHV_REGISTER_NAME n = WHvX64RegisterCr0;
    WHV_REGISTER_VALUE v = {};
    GetRegisters(vp, &n, 1, &v);
    return (v.Reg64 & (1ull << 31)) != 0;
}

bool Partition::TranslateGva(uint32_t vp, uint64_t gva, uint64_t& gpa) const
{
    WHV_TRANSLATE_GVA_RESULT res = {};
    WHV_GUEST_PHYSICAL_ADDRESS out = 0;
    HRESULT hr = WHvTranslateGva(m_handle, vp, gva, WHvTranslateGvaFlagValidateRead, &res, &out);
    if (FAILED(hr) || res.ResultCode != WHvTranslateGvaResultSuccess)
    {
        return false;
    }
    // WHP returns the page base; preserve the intra-page offset.
    gpa = (out & ~uint64_t(0xFFF)) | (gva & 0xFFF);
    return true;
}

} // namespace duetos::vmm
