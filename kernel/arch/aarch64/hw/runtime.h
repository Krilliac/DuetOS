#pragma once

/*
 * DuetOS - AArch64 freestanding runtime hooks (see runtime.cpp).
 *
 * Context: boot CPU, called once each from KernelMainAArch64 before any
 * other subsystem. RandomizeStackCanary must run before the first
 * stack-protected frame that will later return is created.
 */

namespace duetos::arch::aarch64::hw
{

/// Re-seed __stack_chk_guard from CNTPCT_EL0 (+ RNDR when FEAT_RNG is
/// implemented). CNTPCT alone is weak entropy under QEMU TCG.
void RandomizeStackCanary();

/// Run every .init_array entry (namespace-scope dynamic initialisers).
void RunInitArray();

} // namespace duetos::arch::aarch64::hw
