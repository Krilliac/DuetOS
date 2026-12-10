#pragma once

/*
 * Kernel-resident APC queue syscalls — backs Win32 QueueUserAPC,
 * ntdll!NtQueueApcThread, and the alertable-wait drain path.
 *
 * The user-space queue in `userland/libs/kernel32/kernel32.c` is
 * a fast path for self-targeting APCs in single-threaded code.
 * The kernel queue here is the source of truth for cross-thread
 * same-process delivery: a peer thread queues to a target tid,
 * the target's alertable-wait poll calls SYS_DRAIN_USER_APC, and
 * the (pfn, data) pair surfaces in user mode for invocation.
 *
 * Cross-process delivery: SYS_QUEUE_USER_APC accepts a foreign thread
 * handle (from the kCapDebug-gated NtOpenThread) or a raw foreign TID
 * only when the caller holds kCapDebug, and appends to the TARGET
 * process's queue; the target drains it on its next alertable wait.
 * Without kCapDebug a foreign target is refused with -1.
 */

namespace duetos::arch
{
struct TrapFrame;
}

namespace duetos::subsystems::win32
{

/// SYS_QUEUE_USER_APC handler. See syscall.h for the contract.
void DoQueueUserApc(arch::TrapFrame* frame);

/// SYS_DRAIN_USER_APC handler. See syscall.h for the contract.
void DoDrainUserApc(arch::TrapFrame* frame);

/// Non-destructively report whether the calling task currently has at least
/// one queued user-mode APC waiting in its process's `apc_slots[]` table.
/// Used by `NtDoTestAlert` (`subsystems/translation/translate.cpp`).
bool HasPendingUserApcForCurrentTask();

} // namespace duetos::subsystems::win32
