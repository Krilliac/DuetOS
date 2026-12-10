#pragma once

#include "arch/aarch64/hw/fdt.h"
#include "util/types.h"

/*
 * DuetOS - AArch64 interrupt controller (GICv2 / GICv3) for the boot CPU.
 *
 * GICv2 (QEMU `virt` default, gic-version=2): memory-mapped distributor +
 * CPU interface, driven directly here.
 * GICv3 (gic-version=3): distributor + redistributor through the portable
 * `GicV3State` contract (kernel/arch/aarch64/gicv3.h) with real MMIO ops;
 * CPU interface through the ICC_*_EL1 system registers.
 *
 * The version and frame addresses come from the DTB (PlatformInfo). The
 * frames must already be mapped device-nGnRnE in the direct map.
 *
 * Handler table: one (fn, ctx) slot per INTID < kGicMaxHandledIntId, set
 * once at init time by the owning driver; read from IRQ context. No
 * allocation. SPIs are routed to the CPU that enables them, and can be
 * re-routed to any online CPU with GicSetSpiTarget (GICv2 GICD_ITARGETSR
 * byte = the target's CPU-interface bit; GICv3 GICD_IROUTER = its MPIDR
 * affinity, IRM = 0). SGIs/PPIs are configured per CPU (GicEnableIrq acts
 * on the calling CPU's banked registers / redistributor). Configuration
 * is serialised by a spinlock.
 */

namespace duetos::arch::aarch64::hw
{

inline constexpr u32 kGicMaxHandledIntId = 1020;

/// LPIs (GICv3, delivered through the ITS): INTIDs from kGicLpiBase, with
/// handler slots for the first kGicMaxLpis of them.
inline constexpr u32 kGicLpiBase = 8192;
inline constexpr u32 kGicMaxLpis = 64;

/// Priority of the pseudo-NMI class (GICv3): more urgent than the masked
/// PMR (hw.h kPmrIrqMasked = 0x80), so it is signalled inside IRQ-masked
/// sections. Normal sources use kGicDefaultPriority (0xA0).
inline constexpr u8 kGicNmiPriority = 0x20;

using IrqHandler = void (*)(void* ctx, u32 intid);

/// Initialise distributor + this CPU's interface. Returns false (and the
/// caller must leave IRQs masked) if the DTB had no supported GIC or the
/// hardware did not respond.
bool GicInit(const PlatformInfo& info);
/// Bring up the calling secondary CPU's interface (GICv2: banked SGI/PPI
/// registers + GICC; GICv3: its redistributor + ICC_*_EL1). The boot CPU
/// is covered by GicInit. Needs ThisCpu().
bool GicInitThisCpu();

/// Send SGI `sgi` (0..15) to the CPU with CpuLocal index `cpu_index`.
/// Issues DSB ISHST first so prior stores are visible to the target.
void GicSendSgi(u32 cpu_index, u32 sgi);

GicVersion GicActiveVersion();
u32 GicMaxIntId();

/// Configure `intid` (SGI/PPI/SPI) at the default priority, level or edge
/// triggered, route SPIs to this CPU, register `fn`, and enable it.
bool GicEnableIrq(u32 intid, bool edge_triggered, IrqHandler fn, void* ctx);

/// GicEnableIrq at the NMI priority when pseudo-NMI is active (GICv3; see
/// hw.h): the source is then delivered even while the target CPU has IRQs
/// masked (an IrqSpinLock held, the scheduler's switch path, ...), though
/// not while it runs an exception handler (PSTATE.I). On GICv2 it falls
/// back to the normal priority (delivered only when IRQs are unmasked).
/// The handler must be lock-free and must not reschedule; it can run
/// inside any IRQ-masked section of the interrupted CPU.
bool GicEnableNmi(u32 intid, bool edge_triggered, IrqHandler fn, void* ctx);

/// Install the handler for LPI `intid` (kGicLpiBase <= intid <
/// kGicLpiBase + kGicMaxLpis). Only the slot: the LPI itself is enabled
/// through its configuration-table byte and an ITS INV (its.cpp), which
/// must come after this call. False for an INTID outside the slots.
bool GicSetLpiHandler(u32 intid, IrqHandler fn, void* ctx);

/// True once GicInit brought up a GICv3 CPU interface: IRQ masking goes
/// through ICC_PMR_EL1 and GicEnableNmi sources are real NMIs.
bool GicNmiAvailable();

/// Route SPI `intid` to the CPU with CpuLocal index `cpu_index` (must be
/// online: its GIC interface bit / MPIDR is known). False for an SGI/PPI,
/// an INTID beyond the distributor, or an unknown CPU. Any CPU, any time
/// after GicInit; a pending instance may still be delivered to the old
/// target once.
bool GicSetSpiTarget(u32 intid, u32 cpu_index);

/// Read the routing of SPI `intid` back from the distributor: the CpuLocal
/// index it targets, or kMaxCpus if it matches no single known CPU.
u32 GicSpiTarget(u32 intid);

/// IRQ-exception entry: acknowledge, dispatch and EOI every pending
/// interrupt until the CPU interface reports spurious. Returns the number
/// of interrupts handled. Called only from the IRQ vector with IRQs masked.
u32 GicHandlePendingIrqs();

/// Interrupts acknowledged without a registered handler (then EOI'd).
u64 GicUnhandledCount();

} // namespace duetos::arch::aarch64::hw
