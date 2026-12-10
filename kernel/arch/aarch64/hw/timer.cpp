#include "arch/aarch64/hw/timer.h"

#include "arch/aarch64/hw/gic.h"
#include "arch/aarch64/hw/hw.h"
#include "arch/aarch64/hw/percpu.h"
#include "arch/aarch64/timer_arm64.h"
#include "time/tick.h"

/*
 * DuetOS - AArch64 periodic tick (see timer.h).
 */

namespace duetos::arch::aarch64::hw
{

namespace
{

Arm64GenericTimer g_timer;
u64 g_period_ticks = 0;
u64 g_ticks = 0; // written by CPU 0 in IRQ context, read anywhere

u64 ReadFreq(void* /*ctx*/)
{
    return DUETOS_A64_READ_SYSREG(cntfrq_el0);
}

u64 ReadCount(void* /*ctx*/)
{
    Isb(); // keep the counter read from being hoisted above prior code
    return DUETOS_A64_READ_SYSREG(cntvct_el0);
}

u32 ReadCtl(void* /*ctx*/)
{
    return static_cast<u32>(DUETOS_A64_READ_SYSREG(cntv_ctl_el0));
}

void WriteCtl(void* /*ctx*/, u32 value)
{
    DUETOS_A64_WRITE_SYSREG(cntv_ctl_el0, value);
    Isb();
}

u64 ReadCval(void* /*ctx*/)
{
    return DUETOS_A64_READ_SYSREG(cntv_cval_el0);
}

void WriteCval(void* /*ctx*/, u64 value)
{
    DUETOS_A64_WRITE_SYSREG(cntv_cval_el0, value);
}

i32 ReadTval(void* /*ctx*/)
{
    return static_cast<i32>(static_cast<u32>(DUETOS_A64_READ_SYSREG(cntv_tval_el0)));
}

void WriteTval(void* /*ctx*/, i32 value)
{
    DUETOS_A64_WRITE_SYSREG(cntv_tval_el0, static_cast<u64>(static_cast<u32>(value)));
}

constexpr u64 kCntvCtlEnable = 1ULL << 0;
constexpr u64 kCntvCtlIstatus = 1ULL << 2;

u32 g_intid = 0;
void (*g_tick_hook)() = nullptr;

// Per-CPU tick: CNTV_* are banked per CPU, so every CPU re-arms its own
// timer here. Only the boot CPU advances the global tick count (the
// time::TickCount() base); every CPU runs the scheduler hook.
void OnTimerIrq(void* /*ctx*/, u32 /*intid*/)
{
    if ((DUETOS_A64_READ_SYSREG(cntv_ctl_el0) & kCntvCtlIstatus) == 0)
    {
        return;
    }
    DUETOS_A64_WRITE_SYSREG(cntv_tval_el0, g_period_ticks);
    DUETOS_A64_WRITE_SYSREG(cntv_ctl_el0, kCntvCtlEnable);
    Isb();
    const CpuLocal* c = ThisCpu();
    if (c == nullptr || c->index == 0)
    {
        __atomic_store_n(&g_ticks, g_ticks + 1, __ATOMIC_RELAXED);
    }
    if (g_tick_hook != nullptr)
    {
        g_tick_hook();
    }
}

} // namespace

bool TimerInit(u32 intid, u32 hz)
{
    const TimerRegOps ops{nullptr,   &ReadFreq,  &ReadCount, &ReadCtl,  &WriteCtl,
                          &ReadCval, &WriteCval, &ReadTval,  &WriteTval};
    if (hz == 0 || g_timer.Init(ops) != TimerStatus::kOk)
    {
        return false;
    }
    g_period_ticks = g_timer.FrequencyHz() / hz;
    if (g_period_ticks == 0)
    {
        return false;
    }
    g_intid = intid;
    return TimerStartThisCpu();
}

bool TimerStartThisCpu()
{
    if (g_period_ticks == 0 || !GicEnableIrq(g_intid, false, &OnTimerIrq, nullptr))
    {
        return false;
    }
    DUETOS_A64_WRITE_SYSREG(cntv_tval_el0, g_period_ticks);
    DUETOS_A64_WRITE_SYSREG(cntv_ctl_el0, kCntvCtlEnable);
    Isb();
    return true;
}

void TimerSetTickHook(void (*hook)())
{
    g_tick_hook = hook;
}

u64 TimerFrequencyHz()
{
    return g_timer.FrequencyHz();
}

u64 TimerTicks()
{
    return __atomic_load_n(&g_ticks, __ATOMIC_RELAXED);
}

u64 TimerNowNs()
{
    return g_timer.NowNs();
}

} // namespace duetos::arch::aarch64::hw

// Arch-neutral tick source (time/tick.h): the aarch64 scheduler tick is the
// generic-timer IRQ count above (kTickHz in hw/main.cpp == time::kTickHz).
// Arch seam (proposed kernel/arch/arch_timer.h; x86_64 declares the same
// function in arch/x86_64/timer.h): scheduler ticks since boot.
namespace duetos::arch
{

u64 TimerTicks();

u64 TimerTicks()
{
    return ::duetos::arch::aarch64::hw::TimerTicks();
}

} // namespace duetos::arch

namespace duetos::time
{

u64 TickCount()
{
    return ::duetos::arch::aarch64::hw::TimerTicks();
}

} // namespace duetos::time
