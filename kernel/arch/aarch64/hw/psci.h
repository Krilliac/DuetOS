#pragma once

#include "util/types.h"

/*
 * DuetOS - AArch64 PSCI client (SMCCC fast calls via HVC or SMC).
 *
 * The conduit comes from the DTB /psci "method" property (QEMU `virt`:
 * "hvc" when the guest starts at EL1, "smc" when QEMU emulates EL2/EL3 and
 * provides PSCI from EL3 firmware). Function IDs come from
 * kernel/arch/aarch64/psci_virt.h. CPU_ON drives SMP bring-up (smp.cpp).
 *
 * Context: any EL1 context. Not reentrant across CPUs (single CPU today).
 */

namespace duetos::arch::aarch64::hw
{

void PsciInit(bool use_hvc);
bool PsciAvailable();

/// PSCI_VERSION: major in [31:16], minor in [15:0]; 0 if no conduit.
u32 PsciVersion();

/// CPU_ON (SMC64): start `target_mpidr` at physical `entry_pa` with x0 =
/// `context_id`. Returns the PSCI status (0 = SUCCESS, negative = error).
/// Boot CPU only (not reentrant).
i64 PsciCpuOn(u64 target_mpidr, u64 entry_pa, u64 context_id);

/// SYSTEM_OFF. Returns only if the firmware refused (or no conduit).
void PsciSystemOff();

} // namespace duetos::arch::aarch64::hw
