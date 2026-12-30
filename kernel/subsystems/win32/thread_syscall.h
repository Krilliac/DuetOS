#pragma once

#include "util/types.h"

/*
 * Win32 thread-creation syscall handler — backs CreateThread
 * (batch ~47). Spawns a new sched::Task sharing the caller's
 * Process + AddressSpace + cap set (both PE32+ x64 and PE32 i386).
 *
 *   SYS_THREAD_CREATE (45) — cap-gated on kCapSpawnThread.
 *     rdi = start_va, rsi = param, rdx = requested_stack_bytes (0 = default),
 *     with kThreadCreateSuspended in bit 31.
 */

namespace duetos::arch
{
struct TrapFrame;
}

namespace duetos::subsystems::win32
{

/// Bit 31 of the stack size, when the bits above it are clear: the thread
/// starts with a suspend count of 1 and runs after SYS_THREAD_RESUME. A size of
/// 4 GiB or more is only a size.
inline constexpr u64 kThreadCreateSuspended = 1ULL << 31;

void DoThreadCreate(arch::TrapFrame* frame, u64 requested_stack_bytes = 0);

inline void DoThreadCreateWithStackSize(arch::TrapFrame* frame, u64 requested_stack_bytes)
{
    DoThreadCreate(frame, requested_stack_bytes);
}

/// Wait for one local CreateThread handle. Both finite and infinite waits
/// bridge the generation/TID predicate to scheduler enqueue through the
/// slot's stable event sequence; cancellation returns an internal failure
/// sentinel so the outer syscall boundary can unwind and terminate safely.
void DoThreadWait(arch::TrapFrame* frame);

/// Ring-3 entry point for a thread Task. SchedCreateUser
/// launches the Task with this as the ring-0 entry; it reads
/// the thread-specific (start_va, param, stack_top, TEB, mode)
/// from the heap-allocated ThreadDesc pointed at by the Task's
/// `arg`. After TssSetRsp0, PE32+ tasks iretq via
/// EnterUserModeThread (GSBASE = TEB64, RCX = param) while PE32
/// compat tasks iretq via EnterUserMode32 (FSBASE = TEB32,
/// __stdcall stack frame [esp+0]=exit_stub, [esp+4]=param).
[[noreturn]] void Ring3ThreadEntry(void* arg);

} // namespace duetos::subsystems::win32
