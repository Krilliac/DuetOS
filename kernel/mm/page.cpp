#include "mm/page.h"

#include "core/panic.h"
#include "log/klog.h"

namespace duetos::mm
{

namespace
{

constexpr PhysAddr kKernelMinLinkedPhys = 0x100000ULL; // 1 MiB

// Active UEFI physical KASLR slide over [g_kernel_linked_start, g_kernel_linked_end).
// Zero on legacy Multiboot2/GRUB boots. Set once during early single-CPU boot
// in `BootBringupEarly` before any DMA or dynamic frame allocation runs.
constinit PhysAddr g_kernel_linked_start = 0;
constinit PhysAddr g_kernel_linked_end = 0;
constinit u64 g_kernel_phys_slide = 0;

// RAM reachable through the high map. Written once on the boot CPU before any
// high frame exists, read-only afterwards, so readers need no lock.
constinit HighMapRuns g_high_map = {};

[[noreturn]] void PanicPage(const char* message, u64 value)
{
    core::PanicWithValue("mm/page", message, value);
}

} // namespace

void SetKernelPhysSlide(PhysAddr linked_start_phys, PhysAddr linked_end_phys, u64 phys_slide)
{
    if (phys_slide == 0)
    {
        g_kernel_linked_start = 0;
        g_kernel_linked_end = 0;
        g_kernel_phys_slide = 0;
        return;
    }
    if (linked_start_phys < kKernelMinLinkedPhys || linked_end_phys <= linked_start_phys ||
        linked_end_phys > kDirectMapBytes)
    {
        return;
    }
    if (phys_slide >= kDirectMapBytes || linked_end_phys > kDirectMapBytes - phys_slide)
    {
        return;
    }
    g_kernel_linked_start = linked_start_phys;
    g_kernel_linked_end = linked_end_phys;
    g_kernel_phys_slide = phys_slide;
}

void PublishHighPhysMap(const HighMapRuns& runs)
{
    g_high_map = runs;
}

bool TryVirtToPhys(uptr virt, PhysAddr* out_phys)
{
    if (out_phys == nullptr)
    {
        return false;
    }
    if (virt < kKernelVirtualBase || virt >= kKernelVirtualBase + kDirectMapBytes)
    {
        return false;
    }
    const PhysAddr off = static_cast<PhysAddr>(virt - kKernelVirtualBase);
    if (g_kernel_phys_slide != 0 && off >= g_kernel_linked_start && off < g_kernel_linked_end)
    {
        if (g_kernel_phys_slide >= kDirectMapBytes || off >= kDirectMapBytes - g_kernel_phys_slide)
        {
            return false;
        }
        *out_phys = off + g_kernel_phys_slide;
        return true;
    }
    *out_phys = off;
    return true;
}

void* PhysToVirt(PhysAddr phys)
{
    if (phys >= kDirectMapBytes)
    {
        if (HighMapContains(g_high_map, phys))
        {
            return reinterpret_cast<void*>(kHighMapBase + static_cast<uptr>(phys));
        }
        KLOG_ERROR_V("mm/page", "PhysToVirt: address outside direct map", phys);
        PanicPage("PhysToVirt called outside direct map", phys);
    }
    return reinterpret_cast<void*>(static_cast<uptr>(phys) + kKernelVirtualBase);
}

PhysAddr VirtToPhys(const void* virt)
{
    const uptr v = reinterpret_cast<uptr>(virt);
    if (v < kKernelVirtualBase || v >= kKernelVirtualBase + kDirectMapBytes)
    {
        if (v >= kHighMapBase && HighMapContains(g_high_map, v - kHighMapBase))
        {
            return static_cast<PhysAddr>(v - kHighMapBase);
        }
        KLOG_ERROR_V("mm/page", "VirtToPhys: address outside direct map", v);
        PanicPage("VirtToPhys called outside direct map", v);
    }
    PhysAddr phys = 0;
    if (!TryVirtToPhys(v, &phys))
    {
        KLOG_ERROR_V("mm/page", "VirtToPhys: slid physical address outside direct map", v);
        return 0;
    }
    return phys;
}

} // namespace duetos::mm
