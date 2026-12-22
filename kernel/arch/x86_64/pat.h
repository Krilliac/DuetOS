#pragma once

/*
 * DuetOS - IA32_PAT agreement between CPUs.
 *
 * IA32_PAT gives meaning to the PAT/PCD/PWT bits of a page-table entry, and
 * it is per-CPU. The kernel page tables are shared, so one CPU with another
 * PAT value maps the same page with another memory type.
 *
 * Context: any CPU, any IRQ state, after RegisterMsrSafeExtable. No lock, no
 * allocation, not a hot path.
 */

namespace duetos::arch
{

/// Boot self-test, after the APs are up: reads IA32_PAT on every online CPU.
/// Logs one "[pat-selftest] PASS cpus=N" line when they all agree, and
/// "[pat-selftest] FAIL" otherwise.
void PatSelfTest();

} // namespace duetos::arch
