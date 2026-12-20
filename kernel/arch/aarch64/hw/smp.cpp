#include "arch/aarch64/hw/smp.h"

#include "arch/aarch64/cache.h"
#include "arch/aarch64/hw/console.h"
#include "arch/aarch64/hw/gic.h"
#include "arch/aarch64/hw/nmi.h"
#include "arch/aarch64/hw/hw.h"
#include "arch/aarch64/hw/panic.h"
#include "arch/aarch64/hw/percpu.h"
#include "arch/aarch64/hw/psci.h"
#include "arch/aarch64/hw/sched.h"
#include "arch/aarch64/hw/spinlock.h"
#include "arch/aarch64/hw/timer.h"
#include "arch/arch_serial.h"
#include "core/panic.h"
#include "mm/frame_allocator.h"

/*
 * DuetOS - AArch64 SMP bring-up (see smp.h).
 */

extern "C"
{
    extern char __early_pgtbl_start[]; // boot.S early TTBR0 L0 (identity)
    extern char vectors[];             // exceptions.S
    void Aarch64SecondaryEntry();      // hw/secondary.S
    [[noreturn]] void SecondaryMainC(duetos::arch::aarch64::hw::CpuLocal* cpu, duetos::u64 entry_el);
}

namespace duetos::arch::aarch64::hw
{

namespace
{

constexpr u64 kTcrEpd0 = 1ULL << 7;
constexpr u64 kStackFrames = kSchedStackBytes / kPageSize;
constexpr u64 kOnlineTimeoutTicks = 100; // 1 s at 100 Hz

// Final translation-regime values every secondary switches to once it
// runs high (captured on the boot CPU before the first CPU_ON).
u64 g_final_tcr = 0;
u64 g_final_ttbr0 = 0;

void OnReschedSgi(void* /*ctx*/, u32 /*intid*/)
{
    SchedRequestResched();
}

void KickCpu(u32 cpu_index)
{
    GicSendSgi(cpu_index, kSgiReschedule);
}

// ---- self-test -----------------------------------------------------------

constexpr u32 kHammerIters = 20000;
IrqSpinLock g_hammer_lock;
u64 g_hammer_counter = 0; // guarded by g_hammer_lock (deliberately non-atomic)

void HammerMain(void* /*arg*/)
{
    for (u32 i = 0; i < kHammerIters; ++i)
    {
        const u64 daif = g_hammer_lock.LockIrqSave();
        const u64 v = g_hammer_counter;
        asm volatile("" ::: "memory"); // keep the load/store pair a real RMW window
        g_hammer_counter = v + 1;
        g_hammer_lock.UnlockIrqRestore(daif);
    }
}

} // namespace

bool SmpInstallReschedSgi()
{
    // The panic stop and the NMI test SGI are NMI class (GICv3 pseudo-NMI):
    // they reach a CPU spinning with IRQs masked.
    if (!GicEnableIrq(kSgiReschedule, true, &OnReschedSgi, nullptr) ||
        !GicEnableNmi(kSgiPanicStop, true, &PanicStopSgiHandler, nullptr) ||
        !GicEnableNmi(kSgiNmiTest, true, &NmiTestSgiHandler, nullptr))
    {
        return false;
    }
    if (ThisCpu()->index == 0)
    {
        PanicMarkStopSgiReady();
    }
    return true;
}

u32 SmpBootSecondaries(const PlatformInfo& info)
{
    SchedSetKick(&KickCpu);
    if (!PsciAvailable() || !info.cpus_all_psci)
    {
        ConsoleWrite("[smp] no PSCI enable-method for every CPU; staying uniprocessor\n");
        return CpuCountOnline();
    }
    g_final_tcr = DUETOS_A64_READ_SYSREG(tcr_el1);
    g_final_ttbr0 = DUETOS_A64_READ_SYSREG(ttbr0_el1);
    const u64 boot_aff = ThisCpu()->mpidr;
    const u64 entry_pa = KernelImageVirtToPhys(reinterpret_cast<const void*>(&Aarch64SecondaryEntry));
    u32 next = 1;
    for (u32 i = 0; i < info.cpu_count && next < kMaxCpus; ++i)
    {
        const u64 aff = MpidrAffinity(info.cpu_mpidr[i]);
        if (aff == boot_aff)
        {
            continue;
        }
        auto stack = mm::AllocateContiguousFrames(kStackFrames);
        auto block_frame = mm::AllocateFrame();
        if (!stack.has_value() || !block_frame.has_value())
        {
            core::Panic("smp/aarch64", "out of memory for a secondary CPU stack/boot block");
        }
        CpuLocal* c = PerCpuRegister(next, aff);
        c->boot_stack_base = reinterpret_cast<u64>(PhysToVirt(stack.value()));
        c->boot_stack_top = c->boot_stack_base + kSchedStackBytes;

        auto* b = static_cast<SecondaryBootBlock*>(PhysToVirt(block_frame.value()));
        b->mair = DUETOS_A64_READ_SYSREG(mair_el1);
        b->tcr = g_final_tcr & ~kTcrEpd0;
        b->ttbr0_identity_pa = KernelImageVirtToPhys(__early_pgtbl_start);
        b->ttbr1_pa = DUETOS_A64_READ_SYSREG(ttbr1_el1);
        b->sctlr = DUETOS_A64_READ_SYSREG(sctlr_el1);
        b->stack_top = c->boot_stack_top;
        b->cpu_local = reinterpret_cast<u64>(c);
        b->entry = reinterpret_cast<u64>(&SecondaryMainC);
        b->vbar = reinterpret_cast<u64>(vectors);
        // The CPU reads the block with the MMU (and so the D-cache) off.
        DcacheCleanRange(b, sizeof(*b));

        const i64 rc = PsciCpuOn(info.cpu_mpidr[i], entry_pa, block_frame.value());
        if (rc != 0)
        {
            ConsoleWrite("[smp] CPU_ON MPIDR=");
            ConsoleWriteHex(info.cpu_mpidr[i]);
            ConsoleWrite(" refused, PSCI status ");
            ConsoleWriteDec(static_cast<u64>(-rc));
            ConsoleWrite(" (negated)\n");
            PerCpuUnregisterLast();
            mm::FreeFrame(block_frame.value());
            mm::FreeContiguousFrames(stack.value(), kStackFrames);
            continue;
        }
        const u64 deadline = TimerTicks() + kOnlineTimeoutTicks;
        while (__atomic_load_n(&c->online, __ATOMIC_ACQUIRE) == 0)
        {
            if (TimerTicks() > deadline)
            {
                // It may still come up later and use the block and stack:
                // nothing can be reclaimed safely.
                core::PanicWithValue("smp/aarch64", "secondary CPU accepted CPU_ON but never came online",
                                     info.cpu_mpidr[i]);
            }
            SleepTicks(1);
        }
        mm::FreeFrame(block_frame.value());
        ConsoleWrite("[smp] CPU ");
        ConsoleWriteDec(next);
        ConsoleWrite(" MPIDR=");
        ConsoleWriteHex(aff);
        ConsoleWrite(" online (entered at EL");
        ConsoleWriteDec(c->entry_el);
        ConsoleWrite(", running at EL1): own stack, VBAR, ");
        ConsoleWrite(GicActiveVersion() == GicVersion::kV3 ? "redistributor + ICC" : "GICC");
        ConsoleWrite(", timer, reschedule SGI\n");
        ++next;
    }
    const u32 online = CpuCountOnline();
    {
        arch::SerialLineGuard line;
        ConsoleWrite("[smp] ");
        ConsoleWriteDec(online);
        ConsoleWrite(" CPUs online (");
        ConsoleWriteDec(info.cpu_count);
        ConsoleWrite(" in the DTB, PSCI CPU_ON)\n");
    }
    return online;
}

bool SmpSelfTest()
{
    const u32 ncpu = CpuCountOnline();
    Thread* threads[kMaxCpus] = {};
    g_hammer_counter = 0;
    u64 ipis0 = 0;
    for (u32 i = 0; i < ncpu; ++i)
    {
        ipis0 += CpuByIndex(i)->ipis;
    }
    for (u32 i = 0; i < ncpu; ++i)
    {
        threads[i] = ThreadCreate("hammer", &HammerMain, nullptr, i);
        if (threads[i] == nullptr)
        {
            core::Panic("smp/aarch64", "cannot create the contention test threads");
        }
    }
    for (u32 i = 0; i < ncpu; ++i)
    {
        ThreadStart(threads[i]);
    }
    for (u32 i = 0; i < ncpu; ++i)
    {
        (void)Join(threads[i]);
    }
    u64 ipis = 0;
    for (u32 i = 0; i < ncpu; ++i)
    {
        ipis += CpuByIndex(i)->ipis;
    }
    const u64 want = static_cast<u64>(ncpu) * kHammerIters;
    const bool ok = g_hammer_counter == want && (ncpu == 1 || ipis > ipis0);
    {
        arch::SerialLineGuard line;
        ConsoleWrite(ok ? "[smp] spinlock contention PASS: " : "[smp] spinlock contention FAIL: ");
        ConsoleWriteDec(ncpu);
        ConsoleWrite(" CPUs x ");
        ConsoleWriteDec(kHammerIters);
        ConsoleWrite(" locked increments = ");
        ConsoleWriteDec(g_hammer_counter);
        ConsoleWrite(" (want ");
        ConsoleWriteDec(want);
        ConsoleWrite("); reschedule SGIs received so far: ");
        ConsoleWriteDec(ipis);
        ConsoleWrite("\n");
    }
    return ok;
}

} // namespace duetos::arch::aarch64::hw

namespace hw = ::duetos::arch::aarch64::hw;

extern "C" [[noreturn]] void SecondaryMainC(hw::CpuLocal* cpu, duetos::u64 entry_el)
{
    cpu->entry_el = static_cast<duetos::u32>(entry_el);
    // Retire the identity map: same TTBR0/TCR as the boot CPU.
    DUETOS_A64_WRITE_SYSREG(ttbr0_el1, hw::g_final_ttbr0);
    DUETOS_A64_WRITE_SYSREG(tcr_el1, hw::g_final_tcr);
    hw::Isb();
    asm volatile("tlbi vmalle1\n\tdsb nsh\n\tisb" ::: "memory");
    if (hw::ThisCpu() != cpu)
    {
        duetos::core::Panic("smp/aarch64", "secondary entry: TPIDR_EL1 does not match the boot block");
    }
    // Once the CPU interface is up: IRQs masked through the PMR with
    // PSTATE.I clear (pseudo-NMI), so the lock spins below and in the idle
    // loop stay reachable by the panic stop.
    const bool gic_ok = hw::GicInitThisCpu();
    if (gic_ok)
    {
        hw::IrqMaskNmiable();
    }
    if (!gic_ok || !hw::TimerStartThisCpu() || !hw::SmpInstallReschedSgi())
    {
        duetos::core::PanicWithValue("smp/aarch64", "secondary CPU interrupt bring-up failed", cpu->index);
    }
    hw::SchedRunSecondary();
}
