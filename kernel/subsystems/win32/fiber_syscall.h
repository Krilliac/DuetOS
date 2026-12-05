#pragma once

/*
 * Win32 Fiber + Fiber-Local Storage (FLS) syscall handlers.
 *
 *   SYS_FIBER_CONVERT (216) — convert thread to fiber.
 *   SYS_FIBER_CREATE  (217) — create a new fiber with its own stack.
 *   SYS_FIBER_SWITCH  (218) — save/restore GP regs + RSP + RIP.
 *   SYS_FIBER_DELETE  (219) — free fiber slot + stack; rdi = ~0
 *                             (kFiberRevertSentinel) = ConvertFiberToThread.
 *   SYS_FLS_ALLOC     (220) — allocate a per-process FLS slot.
 *   SYS_FLS_FREE      (221) — free a FLS slot.
 *   SYS_FLS_GET       (222) — read per-fiber FLS value.
 *   SYS_FLS_SET       (223) — write per-fiber FLS value.
 *
 * Fiber context is saved/restored through the trap frame: the syscall
 * handler manipulates the TrapFrame fields that iretq will restore,
 * so the target fiber resumes at its saved RIP with its saved RSP.
 *
 * FLS is separate from TLS: FLS values are per-FIBER, TLS values are
 * per-THREAD. When a thread is not a fiber, FLS falls back to per-
 * thread storage (one implicit fiber context per thread).
 */

#include "util/types.h"

namespace duetos::arch
{
struct TrapFrame;
}

namespace duetos::subsystems::win32
{

/// SYS_FIBER_DELETE (219) `rdi` value that means "ConvertFiberToThread":
/// revert the calling thread from a fiber to a plain thread instead of
/// deleting a fiber slot. Real fiber handles are slot+1 (1..kFiberCap)
/// and 0 stays an error, so the all-ones value is unambiguous and the
/// syscall keeps its exact 1-arg ABI (rax = 0 ok, -1 not a fiber).
inline constexpr u64 kFiberRevertSentinel = ~u64(0);

/// User/kernel ABI payload written by extended SYS_FLS_FREE (221) when
/// `frame->rsi != 0 && frame->rdx != 0`: pairs of `(PFLS_CALLBACK_FUNCTION, lpFlsData)`
/// to be invoked safely in ring 3 after the kernel has atomically zeroed the
/// corresponding FLS slots.
struct FlsCallbackPair
{
    u64 callback_va;
    u64 value;
};

/// Extended `rdi` selectors for SYS_FLS_FREE (221) beyond FLS slot indices 0..31:
///   0..31                                   — FlsFree(idx): free slot + drain process-wide
///   kFlsDrainFiberBase + (0..kFiberCap-1)   — drain one fiber's FLS slots on current task
///   kFlsDrainActiveFiber                    — drain active fiber's FLS slots (ConvertFiberToThread)
///   kFlsDrainCurrentThread                  — drain all FLS slots on current task (ExitThread)
inline constexpr u64 kFlsDrainFiberBase = 0x1000ULL;
inline constexpr u64 kFlsDrainActiveFiber = ~u64(1);
inline constexpr u64 kFlsDrainCurrentThread = ~u64(0);
inline constexpr u32 kFlsMaxDrainPairs = 64;

void DoFiberConvert(arch::TrapFrame* frame);
void DoFiberCreate(arch::TrapFrame* frame);
void DoFiberSwitch(arch::TrapFrame* frame);
void DoFiberDelete(arch::TrapFrame* frame);
void DoFlsAlloc(arch::TrapFrame* frame);
void DoFlsFree(arch::TrapFrame* frame);
void DoFlsGet(arch::TrapFrame* frame);
void DoFlsSet(arch::TrapFrame* frame);

} // namespace duetos::subsystems::win32
