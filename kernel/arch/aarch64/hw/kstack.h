#pragma once

#include "util/types.h"

/*
 * DuetOS - AArch64 kernel thread stacks with guard pages.
 *
 * Every thread stack created by ThreadCreate lives in a dedicated TTBR1
 * window (L0 entry 510, [kKstackVBase, kKstackVEnd)), carved into
 * kKstackSlotBytes (32 KiB) slots aligned to their size:
 *
 *   slot base + 0       .. + 16 KiB   guard: never mapped
 *   slot base + 16 KiB  .. + 32 KiB   stack: 4 PMM frames, RW XN
 *
 * so a valid SP in the window always has bit kKstackGuardBit (14) set and
 * an SP that ran into the guard has it clear. exceptions.S uses exactly
 * that test on EL1 synchronous entry (after reserving the 288-byte trap
 * frame) to switch to the per-CPU overflow stack (CpuLocal +0) before it
 * would fault again on the trap-frame stores; the C handler
 * (KstackOverflowTrap, traps.cpp) kills the offending thread.
 *
 * The frames backing a stack need not be contiguous (each page is mapped
 * on its own). The boot CPU's `main` thread (image .stack) and the
 * secondaries' idle threads (PMM, direct map) are not in this window and
 * keep the canary-only check.
 *
 * Ownership: KstackAlloc hands the slot to the caller (sched.cpp owns it
 * through Thread::kstack_slot) until KstackFree, which unmaps (TLBI
 * VAAE1IS) and returns the frames. Concurrency: slot bitmap under an
 * IrqSpinLock; page-table edits under mmu.cpp's runtime lock. Any CPU,
 * thread context (KstackFree is also safe in the switch path).
 */

namespace duetos::arch::aarch64::hw
{

inline constexpr u64 kKstackVBase = 0xFFFFFF0000000000ULL;
inline constexpr u64 kKstackVEnd = 0xFFFFFF8000000000ULL; // == kKernelVBase
inline constexpr u64 kKstackSlotBytes = 32 * 1024;
inline constexpr u64 kKstackBytes = 16 * 1024;
inline constexpr u32 kKstackGuardBit = 14;
inline constexpr u32 kKstackSlots = 512; // 16 MiB of VA, at most 8 L3 tables

static_assert(kKstackBytes == (1ULL << kKstackGuardBit), "exceptions.S tests bit 14 of SP");
static_assert(kKstackSlotBytes == 2 * kKstackBytes, "guard half + stack half");

struct KernelStack
{
    u64 base; // lowest mapped VA (the canary word)
    u64 top;  // initial SP
    u32 slot;
};

/// Map a fresh guarded stack. False on slot, frame or table exhaustion.
bool KstackAlloc(KernelStack* out);

/// Unmap a stack (every CPU) and free its frames and slot.
void KstackFree(u32 slot);

/// True if `va` lies in the guard half of a slot; `*out_slot` = the slot
/// whose stack sits right above it.
bool KstackGuardHit(u64 va, u32* out_slot);

/// Slots currently in use (for leak checks).
u32 KstackInUse();

} // namespace duetos::arch::aarch64::hw
