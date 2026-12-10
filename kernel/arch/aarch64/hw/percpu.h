#pragma once

#include "arch/aarch64/hw/hw.h"
#include "arch/aarch64/hw/spinlock.h"
#include "util/types.h"

/*
 * DuetOS - AArch64 per-CPU state.
 *
 * One CpuLocal per logical CPU in a fixed BSS array (index 0 = the boot
 * CPU, 1.. = secondaries in DTB order). TPIDR_EL1 holds the running CPU's
 * CpuLocal pointer, so ThisCpu() is one MRS. Fields owned by the scheduler
 * (run queue, sleepers, current/idle) are only touched under rq_lock or by
 * the owning CPU with IRQs masked; counters are owner-CPU-written and read
 * racily for reporting.
 *
 * Context: ThisCpu() is valid from PerCpuInitBoot (boot CPU) / the
 * secondary entry (others) onwards. Migratable threads (sched.h, work
 * stealing) can resume on another CPU after any preemption point, so
 * ThisCpu() must only be used with IRQs masked or by pinned threads.
 */

namespace duetos::arch::aarch64::hw
{

inline constexpr u32 kMaxCpus = 8;

struct Thread;

inline constexpr u64 kOverflowStackBytes = 8192;

struct CpuLocal
{
    // Top of this CPU's emergency stack for kernel-stack-overflow
    // handling. MUST stay the first member: exceptions.S loads it with
    // `ldr x0, [tpidr_el1]` (offset 0).
    u64 overflow_stack_top = 0;
    u32 index = 0;
    volatile u32 online = 0; // set by the CPU itself once it schedules
    u64 mpidr = 0;           // MPIDR_EL1 affinity bits (Aff3..Aff0)
    u32 entry_el = 0;        // exception level the CPU was started at

    // Scheduler state (sched.cpp).
    IrqSpinLock rq_lock;
    Thread* current = nullptr;
    Thread* idle = nullptr;
    Thread* rq_head = nullptr;
    Thread* rq_tail = nullptr;
    u32 rq_len = 0;
    Thread* sleepers = nullptr;    // sorted by wake tick
    Thread* switch_prev = nullptr; // handed from the switch path to FinishSwitch
    volatile bool need_resched = false;
    u32 slice_left = 0;
    bool fp_enabled = false; // CPACR_EL1.FPEN = 0b11 for the running thread (fpsimd.cpp)

    // Interrupt controller state (gic.cpp).
    u64 gicr_va = 0;  // GICv3 redistributor RD_base
    u8 gic_cpuif = 0; // GICv2 CPU-interface bit (ITARGETSR0 low byte)

    // Kernel stack this CPU booted on (secondaries: allocated by smp.cpp).
    u64 boot_stack_base = 0;
    u64 boot_stack_top = 0;

    // Counters.
    u64 ticks = 0;
    u64 switches = 0;
    u64 preemptions = 0;
    u64 ipis = 0;
    u64 threads_run = 0;
};
static_assert(__builtin_offsetof(CpuLocal, overflow_stack_top) == 0, "exceptions.S reads CpuLocal+0");

CpuLocal* CpuByIndex(u32 index);
u32 CpuCountOnline();
u32 CpuCountConfigured();

/// Record the boot CPU as index 0 and point TPIDR_EL1 at it.
void PerCpuInitBoot();

/// Register CPU `index` (secondary) with its MPIDR; returns its CpuLocal.
CpuLocal* PerCpuRegister(u32 index, u64 mpidr);

/// Drop the most recently registered slot (its CPU failed CPU_ON and
/// never ran).
void PerCpuUnregisterLast();

/// TPIDR_EL1 = cpu (called on the CPU itself).
void PerCpuInstall(CpuLocal* cpu);

inline CpuLocal* ThisCpu()
{
    return reinterpret_cast<CpuLocal*>(DUETOS_A64_READ_SYSREG(tpidr_el1));
}

inline u64 MpidrAffinity(u64 mpidr)
{
    return mpidr & 0xFF00FFFFFFULL;
}

} // namespace duetos::arch::aarch64::hw
