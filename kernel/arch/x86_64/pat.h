#pragma once

/*
 * DuetOS - IA32_PAT agreement between CPUs.
 *
 * IA32_PAT gives meaning to the PAT/PCD/PWT bits of a page-table entry, and
 * it is per-CPU. The kernel page tables are shared, so one CPU with another
 * PAT value maps the same page with another memory type. The first CPU to
 * change its PAT publishes the value here; an AP takes it over during bring-up
 * and the boot CPU takes it back after S3, which resets the register.
 *
 * Context: any CPU, any IRQ state, after RegisterMsrSafeExtable. No lock, no
 * allocation, not a hot path.
 */

namespace duetos::arch
{

/// Record this CPU's IA32_PAT as the value every CPU must run with. Call it
/// once every online CPU has it.
void PatPublishFromThisCpu();

/// Load the published IA32_PAT into this CPU and drop its TLB. A no-op while
/// nothing is published or when the CPU already has the value. A failed write
/// logs a warning: that CPU keeps the reset type (uncached), which is slow but
/// safe.
void PatApplyToThisCpu();

/// Boot self-test, after the APs are up: reads IA32_PAT on every online CPU.
/// Logs one "[pat-selftest] PASS cpus=N" line when they all have the published
/// value (the caller's own while nothing is published), and
/// "[pat-selftest] FAIL" otherwise.
void PatSelfTest();

} // namespace duetos::arch
