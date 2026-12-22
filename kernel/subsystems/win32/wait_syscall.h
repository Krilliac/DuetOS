#pragma once

/*
 * SYS_WAIT_MULTI - Win32 WaitForMultipleObjects(Ex), and the alertable
 * and process-handle cases of WaitForSingleObject(Ex) and SleepEx. The
 * handler turns handles into wait items; the wait itself is
 * ipc::KMultiWait.
 */

namespace duetos::arch
{
struct TrapFrame;
}

namespace duetos::subsystems::win32
{

/// rdi = count, rsi = user array of handles (4 bytes each for a PE32
/// process, else 8), rdx = mode, r10 = timeout in ms (low 32 bits,
/// 0xFFFFFFFF = infinite).
///
/// Mode: 0 = wait-any, kWaitModeAlertable = alertable wait-any,
/// kWaitModeAlertable | 1 = alertable wait-all. Every other value is a
/// plain wait-all, because callers pass a raw BOOL here and any non-zero
/// BOOL is true.
///
/// rax: index (or 0 for wait-all), 0x80 + index when a taken mutex was
/// abandoned, 0xC0 when a user APC is pending, 0x101 when the thread was
/// alerted, 0x102 on timeout, -1 on a bad argument or handle.
///
/// A count of 0 is accepted only with kWaitModeAlertable: an alertable
/// sleep. The handler consumes the alert but leaves APCs queued for
/// SYS_DRAIN_USER_APC.
void DoWaitMulti(arch::TrapFrame* frame);

inline constexpr unsigned long long kWaitModeAlertable = 0x40000000ULL;

} // namespace duetos::subsystems::win32
