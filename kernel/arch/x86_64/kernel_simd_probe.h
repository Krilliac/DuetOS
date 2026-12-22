#pragma once

/*
 * DuetOS - tests of the kernel vector sections (arch/x86_64/fpu.h) on the
 * running machine. The row kernels themselves are checked against the scalar
 * blend in tests/host/test_blend.cpp.
 */

namespace duetos::arch
{

/// Boot self-test, one CPU, a few microseconds. Gives the current task a
/// known pattern in xmm/ymm0-15, MXCSR and FCW, opens a section, blends, and
/// checks that the pattern is back afterwards, that the blend is exact, and
/// that a nested section and one in interrupt context are refused. Prints
/// `[kernel-simd-selftest] PASS ...` or FAIL.
/// Context: a task, after PerCpuInitBsp and FpuInit.
void KernelSimdSelfTest();

/// Stress run behind the cmdline token `simd_probe=1`, 2 s, no-op otherwise.
/// Every online CPU gets a ring-3 task that keeps a pattern in xmm/ymm0-15
/// and compares it over and over, and a kernel task that blends in vector
/// sections as fast as it can while it keeps a pattern of its own in the same
/// registers; timer interrupts and yields switch between them. Prints `[simd-probe] PASS ...` only if no register ever changed,
/// no blended pixel was wrong, and both tasks ran on every CPU.
/// Synchronous. Context: the boot task, after SMP is up; may sleep. Runs at
/// most once per boot. Graded by tools/test/kernel-simd-smoke.sh.
void KernelSimdProbeRunIfRequested();

} // namespace duetos::arch
