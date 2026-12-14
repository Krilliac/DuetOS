#pragma once

#include "util/types.h"

/*
 * DuetOS — HPET (High Precision Event Timer) driver, v0.
 *
 * Wraps the MMIO window described by the ACPI HPET table:
 *   - Capabilities register at +0x00 (read-only).
 *   - General configuration at +0x10.
 *   - Main counter at +0xF0 (64-bit; read as hi-lo-hi 32-bit halves
 *     because the spec does not promise an atomic 64-bit MMIO load).
 *
 * v0 scope:
 *   - Main counter is enabled at init; drivers can poll
 *     `HpetReadCounter()` for sub-tick precision time.
 *   - Period (femtoseconds / tick) exposed via
 *     `HpetPeriodFemtoseconds()` so callers can convert counter
 *     deltas to nanoseconds without a second MMIO read.
 *   - Per-timer IRQ routing is NOT configured here — that lands
 *     when a consumer needs HPET-driven interrupts (the LAPIC
 *     timer still owns the 100 Hz scheduler tick).
 *
 * Missing features that'll land with their first consumer:
 *   - Per-timer comparator programming (for one-shot or periodic
 *     HPET-driven interrupts independent of the LAPIC timer).
 *   - Legacy replacement mode (LEG_RT_CNF bit) for PIT/RTC IRQ
 *     routing — we've already moved the tick off the PIT, so
 *     there's no callsite that cares.
 *   - 32-bit counter fallback (for the rare chipset that sets
 *     COUNT_SIZE_CAP=0). HpetInit disables the HPET on such parts
 *     (debug builds panic) and the timekeeper falls back to the TSC.
 *
 * Context: kernel. Run once after AcpiInit + PagingInit.
 */

namespace duetos::arch
{

/// Map the HPET MMIO window, log capabilities, enable the main
/// counter. No-op (with a Warn log line) if ACPI didn't find an
/// HPET table.
void HpetInit();

/// Re-enable the HPET main counter after an S3 resume WITHOUT
/// re-mapping MMIO. The g_mmio pointer from HpetInit survives in
/// RAM. The counter register is reset by the platform, so this
/// halts, zeroes, and re-enables it, then calls
/// time::TimekeeperResume() (also with no HPET: the TSC restarted
/// too) so MonotonicNs() continues across the sleep.
/// BSP, IRQs off, APs parked (ResumePlatform).
void HpetResume();

/// Read the 64-bit main counter. Returns 0 if HpetInit wasn't
/// called successfully.
u64 HpetReadCounter();

/// Femtoseconds per counter tick. 1 ns = 1'000'000 fs; 10 MHz HPET
/// is 100 MHz-equivalent period = 100'000'000 fs; 14.318 MHz is
/// ~69841279 fs. Returns 0 if HpetInit wasn't called successfully.
u32 HpetPeriodFemtoseconds();

/// Mark the HPET unusable: drops the MMIO window AND the period together,
/// so every consumer gated on HpetPeriodFemtoseconds() != 0 falls back
/// instead of waiting on a counter that reads 0. Used by HpetInit /
/// HpetSelfTest and by the timekeeper when its bounded calibration finds
/// the counter stalled, backwards or jumping. Idempotent. Boot (BSP).
void HpetDisable();

/// Basic sanity check: read the counter twice (with a bounded busy-
/// wait between) and verify it advanced and did not go backwards.
/// On failure it logs a WARN and calls HpetDisable() (dead-on-arrival
/// HPETs exist on shipping firmware; the timekeeper falls back).
/// No-op if HpetInit wasn't called successfully.
void HpetSelfTest();

} // namespace duetos::arch
