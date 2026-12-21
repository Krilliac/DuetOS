#pragma once

#include "util/types.h"

/*
 * DuetOS - AArch64 hardware layer: shared constants + system-register,
 * barrier and interrupt-mask primitives.
 *
 * Everything under kernel/arch/aarch64/hw/ is aarch64-only (inline asm,
 * MMIO) and is excluded from the x86_64 kernel glob in
 * kernel/CMakeLists.txt. The pure portable-contract layer one directory up
 * (gicv3.cpp, mmu_arm64.cpp, timer_arm64.cpp, pl011_uart.cpp, ...) is
 * driven from here through its *RegOps callback structs.
 *
 * Virtual layout (see kernel/arch/aarch64/linker.ld + boot.S):
 *   kPhysMapBase + PA  - linear map of RAM (normal WB) and MMIO (device)
 *   kKernelVBase + off - the kernel image
 *
 * Context: all helpers are safe from any EL1 context (boot, IRQ, trap).
 *
 * Interrupt masking. GICv2 (and GICv3 before GicInit): PSTATE.I, the
 * classic DAIF mask. GICv3 after GicInit (pseudo-NMI): "IRQs masked" means
 * ICC_PMR_EL1 = kPmrIrqMasked with PSTATE.I left clear, so the CPU
 * interface still signals interrupts more urgent than 0x80 - the NMI class
 * (kGicNmiPriority, gic.h) - while every normal source (0xA0) is held
 * pending. The flags word returned by IrqSaveDisable carries DAIF in bits
 * [9:6] and, in PMR mode, the previous PMR in bits [39:32] plus
 * kIrqFlagsPmr; IrqRestore puts back exactly that state (DAIF first, so a
 * restore never opens a window with I clear and the PMR already
 * unmasked). Exception entry still sets PSTATE.I in hardware, so handlers
 * run fully masked either way. Per ARM IHI 0069H section 12.1.6, writes to
 * ICC_PMR_EL1 are locally self-synchronising for masking (no interrupt below
 * the new mask is taken after the MSR), while Redistributor / CPU-interface
 * observation (unmasking, pre-WFI, pre-daifclr, restore) requires context
 * synchronisation followed by a data synchronisation barrier
 * (`MSR ICC_PMR_EL1 -> ISB -> DSB SY`).
 */

namespace duetos::arch::aarch64::hw
{

inline constexpr u64 kPhysMapBase = 0xFFFF000000000000ULL;
inline constexpr u64 kKernelVBase = 0xFFFFFF8000000000ULL;
inline constexpr u64 kPageSize = 4096ULL;

// Physical address of the QEMU `virt` RAM base. Used only as the
// bare-metal-ELF DTB fallback (QEMU places the DTB there when the kernel
// is not booted through the Linux Image protocol).
inline constexpr u64 kQemuVirtRamBase = 0x40000000ULL;

#define DUETOS_A64_READ_SYSREG(name)                                                                                   \
    (                                                                                                                  \
        []() -> ::duetos::u64                                                                                          \
        {                                                                                                              \
            ::duetos::u64 v_;                                                                                          \
            asm volatile("mrs %0, " #name : "=r"(v_));                                                                 \
            return v_;                                                                                                 \
        }())

#define DUETOS_A64_WRITE_SYSREG(name, value)                                                                           \
    do                                                                                                                 \
    {                                                                                                                  \
        const ::duetos::u64 v_ = (value);                                                                              \
        asm volatile("msr " #name ", %0" ::"r"(v_) : "memory");                                                        \
    } while (0)

inline void Isb()
{
    asm volatile("isb" ::: "memory");
}

inline void DsbSy()
{
    asm volatile("dsb sy" ::: "memory");
}

inline void DsbIsh()
{
    asm volatile("dsb ish" ::: "memory");
}

inline void DsbIshSt()
{
    asm volatile("dsb ishst" ::: "memory");
}

inline void Wfi()
{
    asm volatile("wfi" ::: "memory");
}

/// Set once by GicInit on the boot CPU (IRQs masked, before any secondary
/// starts) when the GICv3 CPU interface is up; never cleared.
extern bool g_irq_pmr_masking;

inline constexpr u64 kPmrUnmasked = 0xF0;  // every configured priority is signalled
inline constexpr u64 kPmrIrqMasked = 0x80; // only the NMI class (priority < 0x80)
inline constexpr u64 kIrqFlagsPmr = 1ULL << 63;
inline constexpr u64 kDaifIBit = 1ULL << 7;
inline constexpr u64 kDaifMask = 0x3C0;

inline bool IrqPmrMasking()
{
    return __atomic_load_n(&g_irq_pmr_masking, __ATOMIC_RELAXED);
}

/// Mask IRQs (PMR in pseudo-NMI mode, else PSTATE.I) and return the flags
/// word for IrqRestore.
inline u64 IrqSaveDisable()
{
    const u64 daif = DUETOS_A64_READ_SYSREG(daif);
    if (IrqPmrMasking())
    {
        const u64 pmr = DUETOS_A64_READ_SYSREG(icc_pmr_el1);
        DUETOS_A64_WRITE_SYSREG(icc_pmr_el1, kPmrIrqMasked);
        return kIrqFlagsPmr | ((pmr & 0xFFu) << 32) | daif;
    }
    asm volatile("msr daifset, #2" ::: "memory");
    return daif;
}

inline void IrqRestore(u64 flags)
{
    if ((flags & kIrqFlagsPmr) != 0)
    {
        DUETOS_A64_WRITE_SYSREG(daif, flags & kDaifMask);
        DUETOS_A64_WRITE_SYSREG(icc_pmr_el1, (flags >> 32) & 0xFFu);
        Isb();
        DsbSy();
        return;
    }
    DUETOS_A64_WRITE_SYSREG(daif, flags);
}

inline void IrqEnable()
{
    if (IrqPmrMasking())
    {
        DUETOS_A64_WRITE_SYSREG(icc_pmr_el1, kPmrUnmasked);
        Isb();
        DsbSy();
    }
    asm volatile("msr daifclr, #2" ::: "memory");
}

/// Fully masked (PSTATE.I set) with the PMR open: the state for an ERET to
/// EL0 (the SPSR decides the mask there) and for an exception return that
/// must not inherit another thread's PMR mask.
inline void IrqMaskForEret()
{
    asm volatile("msr daifset, #2" ::: "memory");
    if (IrqPmrMasking())
    {
        DUETOS_A64_WRITE_SYSREG(icc_pmr_el1, kPmrUnmasked);
        Isb();
        DsbSy();
    }
}

/// WFI from an IRQs-masked context; returns once an interrupt is pending
/// (taken after the caller unmasks). With PMR masking the CPU interface
/// would not signal a masked IRQ at all, so WFI runs with PSTATE.I set and
/// the PMR open instead (the caller's IrqEnable/IrqRestore follows).
inline void WfiMasked()
{
    IrqMaskForEret();
    Wfi();
}

/// Normal IRQs masked but NMIs deliverable: PMR masked with PSTATE.I clear
/// in pseudo-NMI mode, PSTATE.I set otherwise. For code that starts with
/// PSTATE.I set (a secondary CPU's entry) before it takes spinlocks: a CPU
/// that spins with PSTATE.I set on a lock held by a CPU the panic stopped
/// (an NMI can stop a lock holder) would never answer the stop itself.
inline void IrqMaskNmiable()
{
    if (IrqPmrMasking())
    {
        DUETOS_A64_WRITE_SYSREG(icc_pmr_el1, kPmrIrqMasked);
        Isb();
        DsbSy();
        asm volatile("msr daifclr, #2" ::: "memory");
        return;
    }
    asm volatile("msr daifset, #2" ::: "memory");
}

/// Pseudo-NMI only: from an exception handler (PSTATE.I set by the entry,
/// PMR open) switch to "normal IRQs masked by the PMR, PSTATE.I clear", so
/// an NMI-class interrupt can nest into the handler body. A CPU spinning on
/// a lock in a handler then still answers the panic stop. Returns the PMR
/// to hand to NmiWindowClose. No-op (returns 0) in DAIF mode.
inline u64 NmiWindowOpen()
{
    if (!IrqPmrMasking())
    {
        return 0;
    }
    const u64 pmr = DUETOS_A64_READ_SYSREG(icc_pmr_el1);
    DUETOS_A64_WRITE_SYSREG(icc_pmr_el1, kPmrIrqMasked);
    Isb();
    DsbSy();
    asm volatile("msr daifclr, #2" ::: "memory");
    return pmr;
}

/// Back to the exception-handler state: PSTATE.I set first, then the PMR
/// the handler was entered with.
inline void NmiWindowClose(u64 pmr)
{
    if (IrqPmrMasking())
    {
        asm volatile("msr daifset, #2" ::: "memory");
        DUETOS_A64_WRITE_SYSREG(icc_pmr_el1, pmr);
        Isb();
        DsbSy();
    }
}

/// Are normal IRQs masked on this CPU right now (either mechanism)?
inline bool IrqsMaskedNow()
{
    if ((DUETOS_A64_READ_SYSREG(daif) & kDaifIBit) != 0)
    {
        return true;
    }
    return IrqPmrMasking() && DUETOS_A64_READ_SYSREG(icc_pmr_el1) <= kPmrIrqMasked;
}

inline u64 CurrentEl()
{
    return (DUETOS_A64_READ_SYSREG(CurrentEL) >> 2) & 0x3ULL;
}

inline void* PhysToVirt(u64 pa)
{
    return reinterpret_cast<void*>(kPhysMapBase + pa);
}

/// MMIO accessors. `va` must be a device-memory mapping (direct map of an
/// MMIO PA). Single 32-bit access - never split or merged by the compiler.
inline u32 MmioRead32(u64 va)
{
    return *reinterpret_cast<volatile u32*>(va);
}

inline void MmioWrite32(u64 va, u32 value)
{
    *reinterpret_cast<volatile u32*>(va) = value;
}

inline u64 MmioRead64(u64 va)
{
    return *reinterpret_cast<volatile u64*>(va);
}

inline void MmioWrite64(u64 va, u64 value)
{
    *reinterpret_cast<volatile u64*>(va) = value;
}

/// Kernel-image VA <-> PA. Valid only after KernelMainAArch64 recorded the
/// runtime load base (SetKernelPhysBase); before that it returns garbage.
void SetKernelPhysBase(u64 pa);
u64 KernelPhysBase();
u64 KernelImageVirtToPhys(const void* va);

[[noreturn]] void Halt();

} // namespace duetos::arch::aarch64::hw
