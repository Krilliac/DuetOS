#pragma once

#include "util/types.h"

/*
 * DuetOS — arch seam: CPU interrupt-mask / idle primitives.
 *
 * Arch-neutral code today calls the x86_64 inline helpers from
 * arch/x86_64/cpu.h directly (arch::Cli 24 files, arch::Sti 23,
 * arch::ReadRflags 18, arch::Halt 9 — sync/spinlock, sched, mm/kheap,
 * mm/paging, log/klog, ...), which cannot compile for aarch64 (x86 register
 * constraints). This header is the portable replacement those call sites
 * switch to; it is header-only and, until a call site includes it, has no
 * effect on either build.
 *
 *   InterruptState s = InterruptsSaveDisable();  // cli / msr daifset,#2
 *   ...critical section...
 *   InterruptsRestore(s);                        // re-enable only if it was
 *
 * Mapping:
 *   x86_64   RFLAGS.IF via pushfq/cli/sti, pause, hlt
 *   aarch64  PSTATE.I via DAIF / daifset / daifclr, yield, wfi
 *
 * Context: any kernel context. Affects only the calling CPU. No memory
 * side effects beyond the compiler barrier each primitive implies.
 */

namespace duetos::arch
{

/// Opaque saved interrupt state: RFLAGS on x86_64, DAIF on aarch64.
using InterruptState = u64;

#if defined(__x86_64__)

inline constexpr u64 kInterruptStateIfBit = 1ULL << 9; // RFLAGS.IF

inline InterruptState InterruptsSaveDisable()
{
    u64 flags = 0;
    asm volatile("pushfq; pop %0; cli" : "=r"(flags) : : "memory");
    return flags;
}

inline void InterruptsRestore(InterruptState state)
{
    if ((state & kInterruptStateIfBit) != 0)
    {
        asm volatile("sti" ::: "memory");
    }
}

inline void InterruptsEnable()
{
    asm volatile("sti" ::: "memory");
}

inline void InterruptsDisable()
{
    asm volatile("cli" ::: "memory");
}

inline bool InterruptsEnabled()
{
    u64 flags = 0;
    asm volatile("pushfq; pop %0" : "=r"(flags));
    return (flags & kInterruptStateIfBit) != 0;
}

/// Spin-wait hint for busy loops.
inline void CpuRelaxHint()
{
    asm volatile("pause" ::: "memory");
}

/// Sleep until the next interrupt (caller has interrupts enabled).
inline void WaitForInterrupt()
{
    asm volatile("hlt" ::: "memory");
}

[[noreturn]] inline void HaltForever()
{
    for (;;)
    {
        asm volatile("cli; hlt" ::: "memory");
    }
}

#elif defined(__aarch64__)

inline constexpr u64 kInterruptStateIBit = 1ULL << 7; // DAIF.I

inline InterruptState InterruptsSaveDisable()
{
    u64 daif = 0;
    asm volatile("mrs %0, daif\n\tmsr daifset, #2" : "=r"(daif) : : "memory");
    return daif;
}

inline void InterruptsRestore(InterruptState state)
{
    if ((state & kInterruptStateIBit) == 0)
    {
        asm volatile("msr daifclr, #2" ::: "memory");
    }
}

inline void InterruptsEnable()
{
    asm volatile("msr daifclr, #2" ::: "memory");
}

inline void InterruptsDisable()
{
    asm volatile("msr daifset, #2" ::: "memory");
}

inline bool InterruptsEnabled()
{
    u64 daif = 0;
    asm volatile("mrs %0, daif" : "=r"(daif));
    return (daif & kInterruptStateIBit) == 0;
}

inline void CpuRelaxHint()
{
    asm volatile("yield" ::: "memory");
}

inline void WaitForInterrupt()
{
    asm volatile("wfi" ::: "memory");
}

[[noreturn]] inline void HaltForever()
{
    asm volatile("msr daifset, #0xf" ::: "memory");
    for (;;)
    {
        asm volatile("wfe" ::: "memory");
    }
}

#else
#error "arch/arch_cpu.h: unsupported architecture"
#endif

} // namespace duetos::arch
