#include "arch/aarch64/hw/percpu.h"

#include "core/panic.h"

/*
 * DuetOS - AArch64 per-CPU state (see percpu.h).
 */

namespace duetos::arch::aarch64::hw
{

namespace
{

CpuLocal g_cpus[kMaxCpus];
u32 g_configured = 0;
alignas(16) u8 g_overflow_stacks[kMaxCpus][kOverflowStackBytes];

void SetOverflowStack(CpuLocal* c, u32 index)
{
    c->overflow_stack_top = reinterpret_cast<u64>(&g_overflow_stacks[index][0]) + kOverflowStackBytes;
}

} // namespace

CpuLocal* CpuByIndex(u32 index)
{
    return (index < g_configured) ? &g_cpus[index] : nullptr;
}

u32 CpuCountConfigured()
{
    return g_configured;
}

u32 CpuCountOnline()
{
    u32 n = 0;
    for (u32 i = 0; i < g_configured; ++i)
    {
        n += (__atomic_load_n(&g_cpus[i].online, __ATOMIC_ACQUIRE) != 0) ? 1u : 0u;
    }
    return n;
}

void PerCpuInstall(CpuLocal* cpu)
{
    DUETOS_A64_WRITE_SYSREG(tpidr_el1, reinterpret_cast<u64>(cpu));
    Isb();
}

void PerCpuInitBoot()
{
    CpuLocal* c = &g_cpus[0];
    c->index = 0;
    c->mpidr = MpidrAffinity(DUETOS_A64_READ_SYSREG(mpidr_el1));
    SetOverflowStack(c, 0);
    if (g_configured == 0)
    {
        g_configured = 1;
    }
    PerCpuInstall(c);
}

CpuLocal* PerCpuRegister(u32 index, u64 mpidr)
{
    if (index == 0 || index >= kMaxCpus || index != g_configured)
    {
        core::PanicWithValue("arch/aarch64/percpu", "CPUs must be registered densely after the boot CPU", index);
    }
    CpuLocal* c = &g_cpus[index];
    c->index = index;
    c->mpidr = MpidrAffinity(mpidr);
    SetOverflowStack(c, index);
    // Publish the slot before the CPU is started (smp.cpp cleans the boot
    // block to PoC; the CpuLocal itself is read with the MMU on).
    __atomic_store_n(&g_configured, index + 1, __ATOMIC_RELEASE);
    return c;
}

void PerCpuUnregisterLast()
{
    if (g_configured > 1)
    {
        CpuLocal* c = &g_cpus[g_configured - 1];
        c->mpidr = 0;
        c->boot_stack_base = 0;
        c->boot_stack_top = 0;
        __atomic_store_n(&g_configured, g_configured - 1, __ATOMIC_RELEASE);
    }
}

} // namespace duetos::arch::aarch64::hw
