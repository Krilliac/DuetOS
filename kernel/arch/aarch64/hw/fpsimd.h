#pragma once

#include "util/types.h"

/*
 * DuetOS - AArch64 lazy FP/SIMD context switching.
 *
 * Policy: CPACR_EL1.FPEN = 0b00 (FP/SIMD traps at EL1 and EL0) whenever a
 * thread is switched in. The first FP/SIMD instruction an EL0 thread
 * executes after that traps (ESR EC 0x07) to FpTrapEl0, which allocates
 * the thread's FpState on its first use ever (zeroed: V0-V31 = 0,
 * FPCR = FPSR = 0), sets FPEN = 0b11, restores the state and returns to
 * re-execute the instruction; the thread then "owns" the live registers
 * (Thread::fp_live). At switch-out (FpSwitchOut, inside the scheduler's
 * switch path) only an owning thread's V0-V31 + FPCR + FPSR are saved,
 * and FPEN goes back to 0b00. A thread that never touches FP costs one
 * branch per switch; one that does costs a save per switch-out and a trap
 * + restore per time slice in which it uses FP. Because the state is
 * always saved at switch-out, a thread can migrate freely.
 *
 * The kernel itself never uses FP/SIMD (-mgeneral-regs-only); an EL1
 * FP/SIMD trap stays fatal.
 *
 * Ownership: Thread::fp is owned by the thread (heap, freed with the
 * Thread). Context: both entry points run on the thread's CPU with IRQs
 * masked (switch path / synchronous exception entry).
 */

namespace duetos::arch::aarch64::hw
{

struct alignas(16) FpState
{
    u64 v[64]; // q0..q31, low then high doubleword
    u64 fpcr;
    u64 fpsr;
};
static_assert(sizeof(FpState) == 528, "FpState layout is fixed by fpsimd.S");

struct Thread;
struct CpuLocal;

/// EL0 FP/SIMD access trap on the current thread. False only if the
/// state could not be allocated (the caller kills the process).
bool FpTrapEl0(Thread* t);

/// Scheduler switch path (IRQs masked, before the register switch): save
/// `prev`'s live FP state unless it is exiting, and re-arm the trap.
void FpSwitchOut(CpuLocal* c, Thread* prev, bool prev_exiting);

/// Free a thread's FP state (thread teardown).
void FpRelease(Thread* t);

/// fork(): give `child` (not yet started) a copy of `parent`'s FP/SIMD
/// state. `parent` is the current thread (IRQs masked): live registers are
/// saved first. Nothing to do if the parent never used FP. False on OOM.
bool FpCopyForFork(Thread* parent, Thread* child);

/// execve(): drop the current thread's FP/SIMD state (IRQs masked). The
/// new image starts with FP trapping again and zeroed registers on first
/// use.
void FpResetForExec(Thread* t);

struct FpStats
{
    u64 traps;    // EL0 first-use traps served
    u64 saves;    // switch-out saves
    u64 restores; // trap-time restores
    u64 states;   // FpState blocks allocated
};

FpStats FpGetStats();

/// Two EL0 processes on one CPU, each filling V1-V30 with its own pattern,
/// its own FPCR rounding mode and FPSR flags, accumulating with FADD and
/// yielding between checks; both must see their registers intact and the
/// right sums. Prints the [fpsimd] line.
bool FpSelfTest();

} // namespace duetos::arch::aarch64::hw
