#pragma once

#include "util/types.h"

/*
 * Win32 thread-creation syscall handler — backs CreateThread
 * (batch ~47). Spawns a new sched::Task sharing the caller's
 * Process + AddressSpace + cap set.
 *
 *   SYS_THREAD_CREATE (45) — cap-gated on kCapSpawnThread.
 */

namespace duetos::arch
{
struct TrapFrame;
}

namespace duetos::subsystems::win32
{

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
/// the thread-specific (start_va, param, stack_top) from the
/// heap-allocated ThreadDesc pointed at by the Task's `arg`.
/// After the usual TssSetRsp0 / CR3 is already current / set
/// user_gs_base, iretq's into ring 3 at `start_va` with
/// `param` in rcx (Win32 x64 calling convention).
[[noreturn]] void Ring3ThreadEntry(void* arg);

} // namespace duetos::subsystems::win32
