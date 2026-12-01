#include "drivers/virtio/virtio.h"

#include "core/init.h"
#include "drivers/pci/pci.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "security/driver_domain.h"

namespace duetos::drivers::virtio
{

namespace
{
VirtioStats g_stats = {};
constinit u32 g_module_generation = 0;
} // namespace

u32 VirtioModuleGeneration()
{
    return __atomic_load_n(&g_module_generation, __ATOMIC_ACQUIRE);
}

VirtioStats GetStats()
{
    return g_stats;
}

void VirtioInit()
{
    if (g_stats.init_done)
        return;
    g_stats = {};
    g_stats.init_done = true;

    const u64 n = pci::PciDeviceCount();
    for (u64 i = 0; i < n; ++i)
    {
        const pci::Device& d = pci::PciDevice(i);
        if (d.vendor_id != kVirtioVendorId)
            continue;
        // Modern devices only: 0x1040..0x107F. Transitional devices
        // (0x1000..0x103F) need a different cap layout that v0
        // doesn't implement; log and skip.
        if (d.device_id < kVirtioDeviceIdBase)
        {
            KLOG_INFO_V("drivers/virtio", "skipping transitional device (modern transport only)",
                        static_cast<u64>(d.device_id));
            continue;
        }

        const VirtioClass pre_cls = VirtioClassFromDeviceId(d.device_id);
        const u16 pre_cls_idx = static_cast<u16>(pre_cls);
        // Preserve already-mounted virtio-blk (`vblk0`) and `"drivers/net"`-owned
        // virtio-net across a `drivers/virtio` domain restart so live VFS mounts
        // and TCP/IP interfaces are not reset mid-flight.
        if ((pre_cls == VirtioClass::kBlock && VirtioBlkIsAttached(d.addr)) ||
            (pre_cls == VirtioClass::kNetwork && VirtioNetIsStaged(d.addr)))
        {
            ++g_stats.probed_total;
            if (pre_cls_idx < 16)
                ++g_stats.by_class[pre_cls_idx];
            ++g_stats.attached;
            continue;
        }

        ++g_stats.probed_total;
        VirtioPciLayout L = VirtioPciProbe(d.addr);
        if (!L.present)
            continue;

        const u16 cls_idx = static_cast<u16>(L.cls);
        if (cls_idx < 16)
            ++g_stats.by_class[cls_idx];

        bool attached = false;
        switch (L.cls)
        {
        case VirtioClass::kEntropy:
            attached = VirtioRngProbe(L);
            break;
        case VirtioClass::kBlock:
            attached = VirtioBlkProbe(L);
            break;
        case VirtioClass::kNetwork:
            attached = VirtioNetProbe(L);
            break;
        case VirtioClass::kGpu:
            // virtio-gpu has its own dedicated probe path under
            // kernel/drivers/gpu/virtio_gpu.cpp — the fabric only
            // notes the find here so the boot summary is honest.
            KLOG_INFO("drivers/virtio", "gpu class detected (handled by drivers/gpu/virtio_gpu)");
            attached = true;
            break;
        case VirtioClass::kConsole:
            attached = VirtioConsoleProbe(L);
            break;
        case VirtioClass::kBalloon:
            attached = VirtioBalloonProbe(L);
            break;
        case VirtioClass::kInput:
            attached = VirtioInputProbe(L);
            break;
        case VirtioClass::kScsi:
        case VirtioClass::kSocket:
            // GAP: virtio-scsi and virtio-vsock class drivers are not in tree
            // yet — park unclaimed functions with FAILED status and BME off so
            // they never sit half-initialized with bus mastering live. Revisit
            // when vsock remote-debug or virtio-scsi lands.
            VirtioPciParkUnclaimed(&L);
            KLOG_INFO_V("drivers/virtio", "unclaimed class parked (FAILED, BME off)", static_cast<u64>(cls_idx));
            break;
        case VirtioClass::kInvalid:
        default:
            VirtioPciParkUnclaimed(&L);
            KLOG_WARN_V("drivers/virtio", "unknown modern device-id class", static_cast<u64>(d.device_id));
            break;
        }
        if (attached)
            ++g_stats.attached;
        else
            VirtioPciParkUnclaimed(&L);
    }

    KLOG_INFO_2V("drivers/virtio", "init complete", "probed", static_cast<u64>(g_stats.probed_total), "attached",
                 static_cast<u64>(g_stats.attached));
}

::duetos::core::Result<void> VirtioShutdown()
{
    // Bump generation first so polling tasks (virtio-input, virtio-console)
    // observe their exit signal before queue memory is released.
    __atomic_fetch_add(&g_module_generation, 1u, __ATOMIC_ACQ_REL);
    VirtioInputQuiesce();
    VirtioConsoleQuiesce();
    VirtioBalloonQuiesce();
    VirtioRngQuiesce();
    g_stats.init_done = false;
    return {};
}

namespace
{

::duetos::core::Result<void> RegisterVirtioModule()
{
    ::duetos::security::RegisterDriverDomain(
        "drivers/virtio",
        []() -> ::duetos::core::Result<void>
        {
            ::duetos::drivers::virtio::VirtioInit();
            return {};
        },
        []() -> ::duetos::core::Result<void> { return ::duetos::drivers::virtio::VirtioShutdown(); });
    return {};
}

} // namespace

KERNEL_INITCALL(Drivers, "drivers/virtio.module", RegisterVirtioModule)

} // namespace duetos::drivers::virtio
