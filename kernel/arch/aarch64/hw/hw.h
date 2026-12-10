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

/// Mask IRQ (PSTATE.I) and return the previous DAIF value.
inline u64 IrqSaveDisable()
{
    const u64 daif = DUETOS_A64_READ_SYSREG(daif);
    asm volatile("msr daifset, #2" ::: "memory");
    return daif;
}

inline void IrqRestore(u64 daif)
{
    DUETOS_A64_WRITE_SYSREG(daif, daif);
}

inline void IrqEnable()
{
    asm volatile("msr daifclr, #2" ::: "memory");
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
