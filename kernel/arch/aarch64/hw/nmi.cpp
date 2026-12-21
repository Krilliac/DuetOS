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
constexpr u64 kHandshakeTimeoutMs = 1000;
constexpr u64 kPostUnlockTimeoutMs = 500;

struct NmiTest
{
    u32 cpu;             // CPU of the critical thread
    u32 expected;        // expected NMI count (2 on SMP: self + cross-CPU; 1 on UP)
    u32 in_section;      // 1 while it spins with IRQs masked (atomic)
    u32 ready_for_cross; // 1 once self-SGI landed, 2 if self-SGI timed out (atomic)
    u32 hits_inside;     // NMIs handled on `cpu` while in_section (atomic)
    u64 pmr_at_nmi;      // ICC_PMR_EL1 as the handler saw it
    u64 pmr_in_section;  // ... and as the section saw it
    u64 daif_in_section;
    u64 ticks_before;   // that CPU's timer ticks entering the section
    u64 ticks_end;      // ... leaving it
    u64 ticks_after;    // ... after unlock once a held-back tick arrives
    u32 masked_entries; // IRQ entries from a PMR-masked context on `cpu`
};

NmiTest g_t{};
IrqSpinLock g_section_lock;
u32 g_masked_entries[kMaxCpus] = {};

u64 ReadCounterOrdered()
{
    Isb();
    return DUETOS_A64_READ_SYSREG(cntvct_el0);
}

u64 MsToTicks(u64 ms)
{
    return DUETOS_A64_READ_SYSREG(cntfrq_el0) * ms / 1000u;
}

void CriticalMain(void* /*arg*/)
{
    CpuLocal* c = ThisCpu(); // pinned thread
    const u32 entries0 = __atomic_load_n(&g_masked_entries[c->index], __ATOMIC_RELAXED);
    const u64 flags = g_section_lock.LockIrqSave();
    g_t.pmr_in_section = DUETOS_A64_READ_SYSREG(icc_pmr_el1);
    g_t.daif_in_section = DUETOS_A64_READ_SYSREG(daif);
    g_t.ticks_before = __atomic_load_n(&c->ticks, __ATOMIC_RELAXED);
    const u64 hold_ticks = MsToTicks(kHoldMs);
    const u64 handshake_ticks = MsToTicks(kHandshakeTimeoutMs);
    const u64 hold_start = ReadCounterOrdered();
    __atomic_store_n(&g_t.in_section, 1u, __ATOMIC_RELEASE);

    // 1. Self-SGI inside the masked section. Wait until it has been handled
    //    before signalling CPU 0 so CPU 0's cross-CPU SGI on the same INTID
    //    cannot coalesce with a still-pending self-SGI.
    GicSendSgi(c->index, kSgiNmiTest);
    const u64 self_start = ReadCounterOrdered();
    while (__atomic_load_n(&g_t.hits_inside, __ATOMIC_ACQUIRE) < 1u &&
           (ReadCounterOrdered() - self_start) < handshake_ticks)
    {
        asm volatile("yield" ::: "memory");
    }

    // 2. Release CPU 0 to send the cross-CPU NMI, then remain masked until both
    //    expected NMIs have landed (bounded) and at least kHoldMs have elapsed
    //    so normal timer-tick suppression is still proved.
    const bool self_ok = __atomic_load_n(&g_t.hits_inside, __ATOMIC_ACQUIRE) >= 1u;
    if (g_t.expected > 1u)
    {
        __atomic_store_n(&g_t.ready_for_cross, self_ok ? 1u : 2u, __ATOMIC_RELEASE);
    }
    if (self_ok)
    {
        const u64 cross_start = ReadCounterOrdered();
        while ((__atomic_load_n(&g_t.hits_inside, __ATOMIC_ACQUIRE) < g_t.expected &&
                (ReadCounterOrdered() - cross_start) < handshake_ticks) ||
               (ReadCounterOrdered() - hold_start) < hold_ticks)
        {
            asm volatile("yield" ::: "memory");
        }
    }
    else
    {
        while ((ReadCounterOrdered() - hold_start) < hold_ticks)
        {
            asm volatile("yield" ::: "memory");
        }
    }

    __atomic_store_n(&g_t.in_section, 0u, __ATOMIC_RELEASE);
    g_t.ticks_end = __atomic_load_n(&c->ticks, __ATOMIC_RELAXED);
    g_t.masked_entries = __atomic_load_n(&g_masked_entries[c->index], __ATOMIC_RELAXED) - entries0;
    g_section_lock.UnlockIrqRestore(flags);

    // IRQs on: poll up to 500 ms for a held-back timer tick to arrive (matching
    // SpinLockSelfTest rather than relying on a fixed 30 ms sleep).
    const u64 tick_ticks = MsToTicks(kPostUnlockTimeoutMs);
    const u64 tick_start = ReadCounterOrdered();
    while (__atomic_load_n(&c->ticks, __ATOMIC_RELAXED) <= g_t.ticks_end &&
           (ReadCounterOrdered() - tick_start) < tick_ticks)
    {
        asm volatile("yield" ::: "memory");
    }
    g_t.ticks_after = __atomic_load_n(&c->ticks, __ATOMIC_RELAXED);
}

} // namespace

void NmiTestSgiHandler(void* /*ctx*/, u32 /*intid*/)
{
    const CpuLocal* c = ThisCpu();
    if (c->index == g_t.cpu && __atomic_load_n(&g_t.in_section, __ATOMIC_ACQUIRE) != 0)
    {
        g_t.pmr_at_nmi = DUETOS_A64_READ_SYSREG(icc_pmr_el1);
        __atomic_fetch_add(&g_t.hits_inside, 1u, __ATOMIC_RELEASE);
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
    const u32 expected = (ncpu > 1) ? 2u : 1u;
    g_t = NmiTest{};
    g_t.cpu = (ncpu > 1) ? 1u : 0u;
    g_t.expected = expected;
    Thread* t = ThreadCreate("nmi-section", &CriticalMain, nullptr, g_t.cpu);
    if (t == nullptr)
    {
        ConsoleWrite("[nmi] pseudo-NMI FAIL: thread creation\n");
        return false;
    }
    ThreadStart(t);
    if (ncpu > 1)
    {
        // Cross-CPU NMI once the critical thread has handled its self-SGI inside
        // the masked section (atomic handshake, no blind sleep or coalescing).
        const u64 wait_ticks = MsToTicks(2u * kHandshakeTimeoutMs);
        const u64 wait_start = ReadCounterOrdered();
        u32 ready = 0;
        while ((ready = __atomic_load_n(&g_t.ready_for_cross, __ATOMIC_ACQUIRE)) == 0 &&
               (ReadCounterOrdered() - wait_start) < wait_ticks)
        {
            asm volatile("yield" ::: "memory");
        }
        if (ready == 1u)
        {
            GicSendSgi(g_t.cpu, kSgiNmiTest);
        }
    }
    (void)Join(t);
    const u32 hits = __atomic_load_n(&g_t.hits_inside, __ATOMIC_ACQUIRE);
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
