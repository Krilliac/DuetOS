#include "arch/aarch64/hw/panic.h"

#include "arch/aarch64/hw/gic.h"
#include "arch/aarch64/hw/hw.h"
#include "arch/aarch64/hw/percpu.h"
#include "arch/aarch64/hw/psci.h"
#include "arch/arch_serial.h"
#include "core/panic.h"

/*
 * DuetOS - AArch64 panic sink (see panic.h).
 *
 * Implements the arch-neutral `core::Panic` / `core::PanicWithValue`
 * contract (core/panic.h) for the aarch64 tier. The x86_64 core/panic.cpp
 * is not portable (GDT/LBR/NMI-watchdog/minidump plumbing); this one does
 * stop-the-world over the GIC: the first CPU to panic owns the console and
 * stops every other online CPU with SGI kSgiPanicStop before it halts.
 * No allocation, no locks; safe from any context including trap handlers.
 */

namespace duetos::arch::aarch64::hw
{

namespace
{

constexpr u32 kNoOwner = 0xFFFFFFFFu;

u32 g_panic_owner = kNoOwner;  // CPU index that owns the panic (atomic)
u32 g_stopped_mask = 0;        // CPUs parked by the stop SGI (atomic)
bool g_stop_sgi_ready = false; // boot CPU installed the stop SGI (atomic)
bool g_power_off = false;      // atomic

} // namespace

[[noreturn]] void Halt()
{
    asm volatile("msr daifset, #0xf" ::: "memory");
    for (;;)
    {
        asm volatile("wfe" ::: "memory");
    }
}

void PanicStopSgiHandler(void* /*ctx*/, u32 /*intid*/)
{
    // Only meaningful once a panic is in flight; a stray SGI is ignored.
    if (__atomic_load_n(&g_panic_owner, __ATOMIC_ACQUIRE) == kNoOwner)
    {
        return;
    }
    __atomic_fetch_or(&g_stopped_mask, 1u << ThisCpu()->index, __ATOMIC_ACQ_REL);
    Halt(); // no EOI: this CPU never takes another interrupt
}

void PanicSetPowerOff(bool power_off)
{
    __atomic_store_n(&g_power_off, power_off, __ATOMIC_RELEASE);
}

void PanicMarkStopSgiReady()
{
    __atomic_store_n(&g_stop_sgi_ready, true, __ATOMIC_RELEASE);
}

} // namespace duetos::arch::aarch64::hw

namespace duetos::core
{

namespace
{

namespace hw = ::duetos::arch::aarch64::hw;

// Claim the panic. Returns this CPU's index (0 before per-CPU state is
// up) or, when another CPU already owns the panic, parks this one.
u32 ClaimPanic()
{
    asm volatile("msr daifset, #0xf" ::: "memory");
    const bool percpu = __atomic_load_n(&hw::g_stop_sgi_ready, __ATOMIC_ACQUIRE);
    const u32 me = percpu ? hw::ThisCpu()->index : 0u;
    u32 expected = hw::kNoOwner;
    if (__atomic_compare_exchange_n(&hw::g_panic_owner, &expected, me, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
    {
        return me;
    }
    if (expected == me)
    {
        // Nested panic on the owning CPU (e.g. a fault while printing).
        arch::SerialWrite("\n[panic] aarch64: nested panic on the owning CPU; halting\n");
        hw::Halt();
    }
    // Another CPU owns the panic and will stop us (or already tried with
    // our IRQs masked): count ourselves stopped and park.
    __atomic_fetch_or(&hw::g_stopped_mask, 1u << me, __ATOMIC_ACQ_REL);
    hw::Halt();
}

void PanicHeader(const char* subsystem, const char* message)
{
    arch::SerialEnterPanicMode();
    arch::SerialWrite("\n[panic] ");
    arch::SerialWrite(subsystem != nullptr ? subsystem : "(null)");
    arch::SerialWrite(": ");
    arch::SerialWrite(message != nullptr ? message : "(null)");
}

void WriteDec(u64 v)
{
    char buf[24];
    u32 n = 0;
    do
    {
        buf[n++] = static_cast<char>('0' + v % 10);
        v /= 10;
    } while (v != 0);
    char out[2] = {0, 0};
    while (n != 0)
    {
        out[0] = buf[--n];
        arch::SerialWrite(out);
    }
}

[[noreturn]] void StopWorldAndHalt(u32 me)
{
    const bool smp = __atomic_load_n(&hw::g_stop_sgi_ready, __ATOMIC_ACQUIRE);
    u32 others = 0;
    u32 total = 1;
    if (smp)
    {
        total = 0;
        for (u32 i = 0; i < hw::CpuCountConfigured(); ++i)
        {
            const hw::CpuLocal* c = hw::CpuByIndex(i);
            if (c == nullptr || c->online == 0)
            {
                continue;
            }
            ++total;
            if (i != me)
            {
                others |= 1u << i;
                hw::GicSendSgi(i, hw::kSgiPanicStop);
            }
        }
        total = total == 0 ? 1 : total;
        const u64 freq = DUETOS_A64_READ_SYSREG(cntfrq_el0);
        const u64 deadline = DUETOS_A64_READ_SYSREG(cntvct_el0) + freq * hw::kPanicStopTimeoutMs / 1000;
        while ((__atomic_load_n(&hw::g_stopped_mask, __ATOMIC_ACQUIRE) & others) != others &&
               DUETOS_A64_READ_SYSREG(cntvct_el0) < deadline)
        {
            asm volatile("yield" ::: "memory");
        }
    }
    const u32 stopped = __atomic_load_n(&hw::g_stopped_mask, __ATOMIC_ACQUIRE) & others;
    const u32 n_others = static_cast<u32>(__builtin_popcount(others));
    const u32 n_stopped = static_cast<u32>(__builtin_popcount(stopped));
    arch::SerialWrite("\n[panic] CPU ");
    WriteDec(me);
    arch::SerialWrite(" stopping the other CPUs: SGI ");
    WriteDec(hw::kSgiPanicStop);
    arch::SerialWrite(" sent to ");
    WriteDec(n_others);
    arch::SerialWrite(" CPU(s), ");
    WriteDec(n_stopped);
    arch::SerialWrite(" stopped (mask ");
    arch::SerialWriteHex(stopped);
    arch::SerialWrite(")\n");
    if (n_stopped == n_others)
    {
        arch::SerialWrite("[panic] aarch64: all ");
        WriteDec(total);
        arch::SerialWrite(" CPU(s) halted\n");
    }
    else
    {
        arch::SerialWrite("[panic] aarch64: ");
        WriteDec(n_others - n_stopped);
        arch::SerialWrite(" CPU(s) did not answer the stop SGI (IRQs masked?); halting this one\n");
    }
    if (__atomic_load_n(&hw::g_power_off, __ATOMIC_ACQUIRE) && hw::PsciAvailable())
    {
        arch::SerialWrite("[panic] PSCI SYSTEM_OFF\n");
        hw::PsciSystemOff();
    }
    hw::Halt();
}

} // namespace

[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    const u32 me = ClaimPanic();
    PanicHeader(subsystem, message);
    StopWorldAndHalt(me);
}

[[noreturn]] void PanicWithValue(const char* subsystem, const char* message, u64 value)
{
    const u32 me = ClaimPanic();
    PanicHeader(subsystem, message);
    arch::SerialWrite(" value=");
    arch::SerialWriteHex(value);
    StopWorldAndHalt(me);
}

} // namespace duetos::core
