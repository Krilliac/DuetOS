#include "arch/aarch64/hw/fpsimd.h"

#include "arch/aarch64/hw/console.h"
#include "arch/aarch64/hw/hw.h"
#include "arch/aarch64/hw/kheap.h"
#include "arch/aarch64/hw/percpu.h"
#include "arch/aarch64/hw/sched.h"
#include "arch/aarch64/hw/user.h"
#include "arch/arch_serial.h"

/*
 * DuetOS - AArch64 lazy FP/SIMD context switching (see fpsimd.h).
 */

extern "C"
{
    // hw/fpsimd.S
    void Aarch64FpSave(duetos::arch::aarch64::hw::FpState* st);
    void Aarch64FpRestore(const duetos::arch::aarch64::hw::FpState* st);
    // hw/user/el0_fp.S (in .rodata).
    extern const duetos::u8 __el0_fp_start[];
    extern const duetos::u8 __el0_fp_end[];
}

namespace duetos::arch::aarch64::hw
{

namespace
{

constexpr u64 kCpacrFpenMask = 3ULL << 20;
constexpr u64 kCpacrFpenNoTrap = 3ULL << 20;

FpStats g_stats{};

void StatAdd(u64* f)
{
    __atomic_fetch_add(f, 1u, __ATOMIC_RELAXED);
}

void SetFpen(bool enable)
{
    const u64 v = DUETOS_A64_READ_SYSREG(cpacr_el1) & ~kCpacrFpenMask;
    DUETOS_A64_WRITE_SYSREG(cpacr_el1, enable ? (v | kCpacrFpenNoTrap) : v);
    Isb();
}

} // namespace

bool FpTrapEl0(Thread* t)
{
    if (t->fp == nullptr)
    {
        auto* st = static_cast<FpState*>(HeapAlloc(sizeof(FpState)));
        if (st == nullptr)
        {
            return false;
        }
        *st = FpState{};
        t->fp = st;
        StatAdd(&g_stats.states);
    }
    CpuLocal* c = ThisCpu();
    SetFpen(true);
    c->fp_enabled = true;
    Aarch64FpRestore(t->fp);
    t->fp_live = true;
    StatAdd(&g_stats.traps);
    StatAdd(&g_stats.restores);
    return true;
}

void FpSwitchOut(CpuLocal* c, Thread* prev, bool prev_exiting)
{
    if (prev->fp_live)
    {
        if (!prev_exiting)
        {
            Aarch64FpSave(prev->fp);
            StatAdd(&g_stats.saves);
        }
        prev->fp_live = false;
    }
    if (c->fp_enabled)
    {
        SetFpen(false);
        c->fp_enabled = false;
    }
}

void FpRelease(Thread* t)
{
    if (t->fp != nullptr)
    {
        HeapFree(t->fp);
        t->fp = nullptr;
    }
}

bool FpCopyForFork(Thread* parent, Thread* child)
{
    if (parent->fp == nullptr)
    {
        return true;
    }
    if (parent->fp_live)
    {
        Aarch64FpSave(parent->fp); // FPEN is on while the state is live
        StatAdd(&g_stats.saves);
    }
    auto* st = static_cast<FpState*>(HeapAlloc(sizeof(FpState)));
    if (st == nullptr)
    {
        return false;
    }
    *st = *parent->fp;
    child->fp = st;
    child->fp_live = false;
    StatAdd(&g_stats.states);
    return true;
}

void FpResetForExec(Thread* t)
{
    if (t->fp_live)
    {
        CpuLocal* c = ThisCpu();
        t->fp_live = false;
        if (c->fp_enabled)
        {
            SetFpen(false);
            c->fp_enabled = false;
        }
    }
    FpRelease(t);
}

FpStats FpGetStats()
{
    FpStats s{};
    s.traps = __atomic_load_n(&g_stats.traps, __ATOMIC_RELAXED);
    s.saves = __atomic_load_n(&g_stats.saves, __ATOMIC_RELAXED);
    s.restores = __atomic_load_n(&g_stats.restores, __ATOMIC_RELAXED);
    s.states = __atomic_load_n(&g_stats.states, __ATOMIC_RELAXED);
    return s;
}

bool FpSelfTest()
{
    const u64 image_bytes = static_cast<u64>(__el0_fp_end - __el0_fp_start);
    const u32 ncpu = CpuCountOnline();
    const u32 cpu = (ncpu > 1) ? 1 : 0;
    const FpStats s0 = FpGetStats();
    Process* a = ProcessCreate(__el0_fp_start, image_bytes, 1, cpu);
    Process* b = ProcessCreate(__el0_fp_start, image_bytes, 2, cpu);
    if (a == nullptr || b == nullptr)
    {
        ConsoleWrite("[fpsimd] FAIL: process creation\n");
        return false;
    }
    ProcessStartPair(a, b); // one run-queue hold: neither runs alone for a round
    ProcessResult ra{};
    ProcessResult rb{};
    ProcessWait(a, &ra);
    ProcessWait(b, &rb);
    const FpStats s1 = FpGetStats();
    const u64 traps = s1.traps - s0.traps;
    const u64 saves = s1.saves - s0.saves;
    // 2 warm-up + 44 FP-round yields each (46 yields), alternating on one CPU.
    // Clean alternation produces 90 traps / 88 saves; keeping the floor at 80
    // still proves genuine alternation (a lone partner yields <=2 traps / 0
    // saves) while giving 8 saves of headroom against a timer-tick preemption
    // skewing one partner while its fp_live is false.
    const bool ok = !ra.killed && !rb.killed && ra.exit_code == 0 && rb.exit_code == 0 && ra.yields == 46 &&
                    rb.yields == 46 && traps >= 80 && saves >= 80 && s1.states - s0.states == 2;
    {
        arch::SerialLineGuard line;
        ConsoleWrite(ok ? "[fpsimd] lazy FP PASS: " : "[fpsimd] lazy FP FAIL: ");
        ConsoleWrite("2 EL0 processes on CPU ");
        ConsoleWriteDec(cpu);
        ConsoleWrite(" (pids ");
        ConsoleWriteDec(ra.pid);
        ConsoleWrite(", ");
        ConsoleWriteDec(rb.pid);
        ConsoleWrite(") x 44 FP rounds with yields kept V1-V30, FPCR rounding mode and FPSR.IXC; FADD sums 11.0 / 22.0 "
                     "exact (exit ");
        ConsoleWriteDec(static_cast<u64>(ra.exit_code));
        ConsoleWrite("/");
        ConsoleWriteDec(static_cast<u64>(rb.exit_code));
        ConsoleWrite("); ");
        ConsoleWriteDec(traps);
        ConsoleWrite(" first-use traps, ");
        ConsoleWriteDec(saves);
        ConsoleWrite(" switch-out saves\n");
    }
    return ok;
}

} // namespace duetos::arch::aarch64::hw
