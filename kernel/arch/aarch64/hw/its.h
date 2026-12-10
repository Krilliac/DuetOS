#pragma once

#include "arch/aarch64/hw/fdt.h"
#include "arch/aarch64/hw/gic.h"
#include "util/types.h"

/*
 * DuetOS - AArch64 GICv3 ITS (Interrupt Translation Service) and LPIs.
 *
 * ItsInit (GICv3 with an "arm,gic-v3-its" node, after GicInit and SMP
 * bring-up):
 *   - LPI configuration table (one byte per LPI: priority 0xA0, bit 1
 *     RES1, enable bit set per mapped LPI) for INTIDs 8192..16383 (GICR_
 *     PROPBASER.IDbits = 13),
 *     shared by every redistributor through GICR_PROPBASER;
 *   - one zeroed 64 KiB-aligned LPI pending table per online CPU
 *     (GICR_PENDBASER), then GICR_CTLR.EnableLPIs;
 *   - the ITS's own tables through GITS_BASER<n>: a flat one-page device
 *     table and a one-page collection table (4 KiB pages);
 *   - a one-page command queue (GITS_CBASER, 128 commands), GITS_CTLR on;
 *   - MAPC + SYNC: collection n -> CPU n's redistributor for every online
 *     CPU (target by processor number or by RD_base PA, per GITS_TYPER.PTA).
 *
 * ItsMapMsi maps one (DeviceID, EventID) to the next free LPI on a CPU's
 * collection: MAPD (device -> its own ITT, one page, 256-byte aligned) on
 * the first event of a device, MAPTI, INV, SYNC, and registers the LPI's
 * handler with the GIC. The MSI doorbell is GITS_TRANSLATER (ITS base +
 * 0x10040); the device writes the EventID there and the bus supplies the
 * DeviceID (PCI: the requester ID through the host bridge's msi-map).
 *
 * Memory: every table is PMM frames reached through the direct map; the
 * tables are cleaned to the point of coherency after each CPU write
 * (D-cache clean), so they are valid whether the ITS / redistributors read
 * them coherently or not. Frames are owned for the kernel's lifetime.
 *
 * Concurrency: one IrqSpinLock serialises the command queue and the
 * mapping state. Called from thread context; never from an IRQ handler.
 */

namespace duetos::arch::aarch64::hw
{

struct ItsInfo
{
    bool up;
    u64 its_pa;
    u32 device_entry_bytes;
    u32 collection_entry_bytes;
    u32 itt_entry_bytes;
    u32 devbits;
    u32 eventid_bits;
    bool pta;     // collections target RD_base PAs (else processor numbers)
    u32 lpi_cpus; // redistributors with LPIs enabled
    u32 commands; // commands the ITS consumed
    u32 lpis_mapped;
};

/// Bring the ITS and LPIs up (see above). False, with a reason printed, if
/// there is no ITS, no LPI support, or the hardware refused a table.
bool ItsInit(const PlatformInfo& info);

/// Map (device_id, event_id) to a fresh LPI delivered to `cpu`; `fn(ctx,
/// lpi)` runs in IRQ context for each message. Returns the LPI INTID (0 on
/// failure: ITS down, `cpu` without a mapped collection (only CPUs online
/// at ItsInit have one), DeviceID beyond the device table or GITS_TYPER.
/// Devbits, EventID beyond the ITT, the kGicMaxLpis handler slots used up,
/// a command error) and the doorbell PA to program as the MSI address (the
/// MSI data is event_id).
u32 ItsMapMsi(u32 device_id, u32 event_id, u32 cpu, IrqHandler fn, void* ctx, u64* out_doorbell_pa);

ItsInfo ItsGetInfo();

} // namespace duetos::arch::aarch64::hw
