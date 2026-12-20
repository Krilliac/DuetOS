/*
 * DuetOS -- MMIO arena growth probe for driver fault-domain restarts.
 * See mmio_restart_probe.h for the contract.
 */

#include "security/mmio_restart_probe.h"

#include "arch/x86_64/serial.h"
#include "core/boot_cmdline.h"
#include "debug/probes.h"
#include "mm/paging.h"
#include "security/driver_domain.h"
#include "security/fault_domain.h"
#include "util/types.h"

namespace duetos::security
{

namespace
{

// Every fault domain whose init hook maps device MMIO. "pci" first: its
// restart is a full rescan, and the drivers restarted after it then re-bind
// against the re-enumerated table.
constexpr const char* kMmioRestartDomains[] = {
    "pci",           "ahci",        "nvme",        "sdhci", "drivers/net", "drivers/usb/xhci", "drivers/virtio",
    "drivers/audio", "drivers/gpu", "framebuffer",
};

struct RestartLeg
{
    bool restarted; // teardown + init both succeeded
    u64 grown;      // arena bytes consumed across the restart
};

RestartLeg RestartAndMeasure(const char* name)
{
    const u64 before = mm::PagingStatsRead().mmio_arena_used_bytes;
    const bool ok = RestartDriverDomain(name).has_value();
    const u64 after = mm::PagingStatsRead().mmio_arena_used_bytes;
    return RestartLeg{ok, after - before};
}

void WriteLegLine(const char* name, const char* restart, u64 grown, u64 first_grown, bool leak)
{
    arch::SerialLineGuard line; // one physical line for the smoke greps
    arch::SerialWrite("[mmio-restart-probe] domain=");
    arch::SerialWrite(name);
    arch::SerialWrite(" restart=");
    arch::SerialWrite(restart);
    arch::SerialWrite(" grown=");
    arch::SerialWriteHex(grown);
    arch::SerialWrite(" first=");
    arch::SerialWriteHex(first_grown);
    arch::SerialWrite(leak ? " leak=yes\n" : " leak=no\n");
}

} // namespace

void MmioRestartProbe()
{
    if (!core::CmdlineMatches(core::FindBootCmdline(0), "mmio-restart-probe", "1"))
    {
        return;
    }

    u32 restarted = 0;
    u32 leaked = 0;
    for (const char* name : kMmioRestartDomains)
    {
        if (core::FaultDomainFind(name) == core::kFaultDomainInvalid)
        {
            WriteLegLine(name, "absent", 0, 0, false);
            continue;
        }
        RestartLeg leg = RestartAndMeasure(name);
        const u64 first_grown = leg.grown;
        if (leg.restarted && leg.grown != 0)
        {
            // The cursor is global: an unrelated first-time map on another
            // CPU (an AML region page, a late ACPI table) can land inside
            // the window. A real restart leak grows on every restart, so
            // only growth on a second restart counts.
            leg = RestartAndMeasure(name);
        }
        const bool leak = leg.restarted && leg.grown != 0;
        WriteLegLine(name, leg.restarted ? "ok" : "err", leg.grown, first_grown, leak);
        if (leg.restarted)
        {
            ++restarted;
        }
        if (leak)
        {
            ++leaked;
        }
    }

    if (restarted != 0 && leaked == 0)
    {
        arch::SerialLineGuard line;
        arch::SerialWrite("[mmio-restart-probe] PASS (restarted=");
        arch::SerialWriteHex(restarted);
        arch::SerialWrite(")\n");
        return;
    }
    {
        arch::SerialLineGuard line;
        arch::SerialWrite("[mmio-restart-probe] FAIL (restarted=");
        arch::SerialWriteHex(restarted);
        arch::SerialWrite(" leaked=");
        arch::SerialWriteHex(leaked);
        arch::SerialWrite(")\n");
    }
    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x4D52u /* 'MR' */);
}

} // namespace duetos::security
