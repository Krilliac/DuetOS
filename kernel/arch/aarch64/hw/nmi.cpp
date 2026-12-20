#include "arch/aarch64/hw/nmi.h"

#include "arch/aarch64/hw/console.h"
#include "arch/aarch64/hw/gic.h"
#include "arch/aarch64/hw/hw.h"
#include "arch/aarch64/hw/percpu.h"
#include "arch/aarch64/hw/sched.h"
#include "arch/aarch64/hw/spinlock.h"
#include "arch/arch_serial.h"

/*
 * DuetOS - AArch64 pseudo-NMI self-test and counters (see nmi.h).
 */

namespace duetos::arch::aarch64::hw
{

namespace
{

constexpr u64 kHoldMs = 30;

struct NmiTest
{
    u32 cpu;            // CPU of the critical thread
    u32 in_section;     // 1 while it spins with IRQs masked (atomic)
    u32 hits_inside;    // NMIs handled on `cpu` while in_section (atomic)
    u64 pmr_at_nmi;     // ICC_PMR_EL1 as the handler saw it
    u64 pmr_in_section; // ... and as the section saw it
    u64 daif_in_section;
    u64 ticks_before;   // that CPU's timer ticks entering the section
    u64 ticks_end;      // ... leaving it
    u64 ticks_after;    // ... kHoldMs after the unlock
    u32 masked_entries; // IRQ entries from a PMR-masked context on `cpu`
};

NmiTest g_t{};
IrqSpinLock g_section_lock;
u32 g_masked_entries[kMaxCpus] = {};

void SpinMs(u64 ms)
{
    const u64 end = DUETOS_A64_READ_SYSREG(cntvct_el0) + DUETOS_A64_READ_SYSREG(cntfrq_el0) * ms / 1000u;
    while (DUETOS_A64_READ_SYSREG(cntvct_el0) < end)
    {
        asm volatile("yield" ::: "memory");
    }
}

void CriticalMain(void* /*arg*/)
{
    CpuLocal* c = ThisCpu(); // pinned thread
    const u32 entries0 = __atomic_load_n(&g_masked_entries[c->index], __ATOMIC_RELAXED);
    const u64 flags = g_section_lock.LockIrqSave();
    g_t.pmr_in_section = DUETOS_A64_READ_SYSREG(icc_pmr_el1);
    g_t.daif_in_section = DUETOS_A64_READ_SYSREG(daif);
    g_t.ticks_before = __atomic_load_n(&c->ticks, __ATOMIC_RELAXED);
    __atomic_store_n(&g_t.in_section, 1u, __ATOMIC_RELEASE);
    GicSendSgi(c->index, kSgiNmiTest); // to itself, from inside the section
    SpinMs(kHoldMs);                   // CPU 0 sends the second one meanwhile
    __atomic_store_n(&g_t.in_section, 0u, __ATOMIC_RELEASE);
    g_t.ticks_end = __atomic_load_n(&c->ticks, __ATOMIC_RELAXED);
    g_t.masked_entries = __atomic_load_n(&g_masked_entries[c->index], __ATOMIC_RELAXED) - entries0;
    g_section_lock.UnlockIrqRestore(flags);
    SpinMs(kHoldMs); // IRQs on: the held-back timer ticks arrive now
    g_t.ticks_after = __atomic_load_n(&c->ticks, __ATOMIC_RELAXED);
}

} // namespace

void NmiTestSgiHandler(void* /*ctx*/, u32 /*intid*/)
{
    const CpuLocal* c = ThisCpu();
    if (c->index == g_t.cpu && __atomic_load_n(&g_t.in_section, __ATOMIC_ACQUIRE) != 0)
    {
        g_t.pmr_at_nmi = DUETOS_A64_READ_SYSREG(icc_pmr_el1);
        __atomic_fetch_add(&g_t.hits_inside, 1u, __ATOMIC_RELAXED);
    }
}

void NmiNoteMaskedEntry()
{
    __atomic_fetch_add(&g_masked_entries[ThisCpu()->index], 1u, __ATOMIC_RELAXED);
}

bool NmiSelfTest()
{
    if (!GicNmiAvailable())
    {
        ConsoleWrite("[nmi] GICv2: no priority masking; IRQs are masked with PSTATE.I (DAIF fallback), "
                     "the NMI-class SGIs 2/3 run at the normal priority\n");
        return true;
    }
    const u32 ncpu = CpuCountOnline();
    g_t = NmiTest{};
    g_t.cpu = (ncpu > 1) ? 1u : 0u;
    Thread* t = ThreadCreate("nmi-section", &CriticalMain, nullptr, g_t.cpu);
    if (t == nullptr)
    {
        ConsoleWrite("[nmi] pseudo-NMI FAIL: thread creation\n");
        return false;
    }
    ThreadStart(t);
    u32 expected = 1;
    if (ncpu > 1)
    {
        // Cross-CPU NMI while the other CPU sits in its masked section.
        const u64 deadline = DUETOS_A64_READ_SYSREG(cntvct_el0) + DUETOS_A64_READ_SYSREG(cntfrq_el0);
        while (__atomic_load_n(&g_t.in_section, __ATOMIC_ACQUIRE) == 0 && DUETOS_A64_READ_SYSREG(cntvct_el0) < deadline)
        {
            asm volatile("yield" ::: "memory");
        }
        SpinMs(5);
        GicSendSgi(g_t.cpu, kSgiNmiTest);
        expected = 2;
    }
    (void)Join(t);
    const u32 hits = __atomic_load_n(&g_t.hits_inside, __ATOMIC_RELAXED);
    const bool masked_ok = g_t.pmr_in_section == kPmrIrqMasked && (g_t.daif_in_section & kDaifIBit) == 0;
    const bool ok = hits == expected && masked_ok && g_t.pmr_at_nmi == kPmrIrqMasked &&
                    g_t.masked_entries >= expected && g_t.ticks_end == g_t.ticks_before &&
                    g_t.ticks_after > g_t.ticks_end;
    {
        arch::SerialLineGuard line;
        ConsoleWrite(ok ? "[nmi] pseudo-NMI PASS: SGI " : "[nmi] pseudo-NMI FAIL: SGI ");
        ConsoleWriteDec(kSgiNmiTest);
        ConsoleWrite(" at priority ");
        ConsoleWriteHex(kGicNmiPriority);
        ConsoleWrite(" handled ");
        ConsoleWriteDec(hits);
        ConsoleWrite("/");
        ConsoleWriteDec(expected);
        ConsoleWrite(" time(s) on CPU ");
        ConsoleWriteDec(g_t.cpu);
        ConsoleWrite(" inside an IrqSpinLock section (ICC_PMR_EL1=");
        ConsoleWriteHex(g_t.pmr_in_section);
        ConsoleWrite(masked_ok ? ", PSTATE.I clear" : ", mask state WRONG");
        ConsoleWrite("; handler saw PMR=");
        ConsoleWriteHex(g_t.pmr_at_nmi);
        ConsoleWrite("); timer ticks during the ");
        ConsoleWriteDec(kHoldMs);
        ConsoleWrite(" ms hold: ");
        ConsoleWriteDec(g_t.ticks_end - g_t.ticks_before);
        ConsoleWrite(", after it: ");
        ConsoleWriteDec(g_t.ticks_after - g_t.ticks_end);
        ConsoleWrite("; panic stop SGI 2 is NMI class\n");
    }
    return ok;
}

} // namespace duetos::arch::aarch64::hw
