#include "drivers/virtio/virtio.h"

#include "arch/x86_64/serial.h"
#include "core/init.h"
#include "core/panic.h"
#include "drivers/pci/pci.h"
#include "drivers/virtio/virtio_console_contract.h"
#include "drivers/virtio/virtio_scsi.h"
#include "drivers/virtio/virtio_vsock.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "security/driver_domain.h"
#include "security/persistence.h"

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
            if (pre_cls_idx < 24u)
                ++g_stats.by_class[pre_cls_idx];
            ++g_stats.attached;
            continue;
        }

        ++g_stats.probed_total;
        VirtioPciLayout L = VirtioPciProbe(d.addr);
        if (!L.present)
            continue;

        const u16 cls_idx = static_cast<u16>(L.cls);
        if (cls_idx < 24u)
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
            attached = VirtioScsiProbe(L);
            break;
        case VirtioClass::kSocket:
            attached = VirtioVsockProbe(L);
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
    VirtioScsiQuiesce();
    VirtioVsockQuiesce();
    g_stats.init_done = false;
    return {};
}

// Single-function detach. The module generation is NOT bumped here: it is the
// whole-module exit signal (VirtioShutdown) that every virtio-input and
// virtio-console worker polls, so bumping it on one eject would stop the
// workers of every other attached function. Each class Detach retires only
// the matched function's worker through its own DriverWorkerLease.
//
// Called from the Device Manager's UI dispatch, so it must not sleep on a
// driver's command gate: virtio-scsi and virtio-blk try-acquire their gates
// and report Busy while a command, quiesce, or re-init is in flight
// (PciTryRescan's rule). Busy is returned only when no class detached the
// function; nothing was torn down then.
VirtioDetachResult VirtioPciDetachDevice(pci::DeviceAddress addr)
{
    bool detached = false;
    detached = VirtioConsoleDetach(addr) || detached;
    detached = VirtioInputDetach(addr) || detached;
    detached = VirtioBalloonDetach(addr) || detached;
    detached = VirtioRngDetach(addr) || detached;
    const VirtioDetachResult scsi = VirtioScsiDetach(addr);
    detached = scsi == VirtioDetachResult::Detached || detached;
    detached = VirtioVsockDetach(addr) || detached;
    const VirtioDetachResult blk = VirtioBlkDetach(addr);
    detached = blk == VirtioDetachResult::Detached || detached;
    detached = VirtioNetDetach(addr) || detached;
    if (detached)
    {
        KLOG_INFO_V("drivers/virtio", "detached PCI function; bdf",
                    (static_cast<u64>(addr.bus) << 8) | (static_cast<u64>(addr.device) << 3) |
                        static_cast<u64>(addr.function));
        return VirtioDetachResult::Detached;
    }
    return (scsi == VirtioDetachResult::Busy || blk == VirtioDetachResult::Busy) ? VirtioDetachResult::Busy
                                                                                 : VirtioDetachResult::NotMine;
}

void VirtioSelfTest()
{
    // 1. Surprise-removal MMIO/PCI read guards.
    if (!VirtioStatusGone(kVirtioMmioGone8) || VirtioStatusGone(kStatusDriverOk) ||
        !VirtioMmioGone16(kVirtioMmioGone16) || VirtioMmioGone16(32u) || !VirtioMmioGone(kVirtioMmioGone32) ||
        VirtioMmioGone(0x10411AF4u) || !VirtioPciIdGone(0xFFFFFFFFu) || !VirtioPciIdGone(0x1041FFFFu) ||
        VirtioPciIdGone(0x10411AF4u))
    {
        core::Panic("drivers/virtio", "selftest: surprise-removal guard misclassified");
    }

    // 2. Multiport console control-packet state machine.
    {
        namespace cc = virtio_console_contract;
        cc::PortTable tbl{};
        cc::InitPortTable(&tbl, /*multiport=*/true, /*device_max_ports=*/4u);
        const cc::ControlMessage add0 = {0u, cc::kCtrlPortAdd, 0u};
        const cc::ControlReply r0 = cc::HandleHostControl(&tbl, add0, nullptr, 0u, /*num_queues=*/10u);
        if (!r0.send_port_ready || r0.port_ready_value != 1u || !r0.send_port_open || !cc::CanRoutePortIo(tbl, 0u))
            core::Panic("drivers/virtio", "selftest: multiport PORT_ADD port 0 failed");

        const cc::ControlMessage add1 = {1u, cc::kCtrlPortAdd, 0u};
        const cc::ControlReply r1 = cc::HandleHostControl(&tbl, add1, nullptr, 0u, /*num_queues=*/10u);
        if (!r1.setup_port_queues || tbl.ports[1].rx_queue_idx != 4u || tbl.ports[1].tx_queue_idx != 5u)
            core::Panic("drivers/virtio", "selftest: multiport PORT_ADD port 1 queue mapping wrong");

        const u8 pname[] = "com.duetos.diag";
        const cc::ControlMessage name1 = {1u, cc::kCtrlPortName, 0u};
        (void)cc::HandleHostControl(&tbl, name1, pname, sizeof(pname) - 1u, /*num_queues=*/10u);
        if (tbl.ports[1].name[0] != 'c' || tbl.ports[1].name[14] != 'g' || tbl.ports[1].name[15] != '\0')
            core::Panic("drivers/virtio", "selftest: multiport PORT_NAME decode wrong");
    }

    // 3. virtio-scsi and virtio-vsock class self-tests (skip gracefully when absent).
    VirtioScsiSelfTest();
    VirtioVsockSelfTest();

    arch::SerialWrite("[virtio-selftest] PASS (multiport-console, scsi, vsock, surprise-removal)\n");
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
            // If the boot-time virtio-rng pull timed out or lost its credit to
            // the health check on a non-RDRAND CPU, a later domain restart may
            // be the first seeding point: flush any deferred secret-store seals.
            (void)::duetos::security::PersistenceFlushDeferredSeals();
            return {};
        },
        []() -> ::duetos::core::Result<void> { return ::duetos::drivers::virtio::VirtioShutdown(); });
    return {};
}

} // namespace

KERNEL_INITCALL(Drivers, "drivers/virtio.module", RegisterVirtioModule)

} // namespace duetos::drivers::virtio
