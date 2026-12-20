#pragma once

#include "util/types.h"

/*
 * SYS_WIN32_DPI_AWARENESS (246) -- per-process Win32 DPI awareness.
 *
 *   rdi = op: 0 GET, 1 SET (low 32 bits only; a PE32 caller enters from
 *         compatibility mode, where the upper halves are undefined)
 *   rsi = value for SET: 0 unaware, 1 system, 2 per-monitor, 3 per-monitor
 *         V2 (low 32 bits only)
 *   rax = the state byte (value | 0x80 once locked), or -1 (invalid op or
 *         value) / -2 (already set by the manifest or an earlier SET).
 *
 * Unprivileged: it reads and CASes only the caller's own
 * Process::win32_dpi_state (policy: dpi_awareness_policy.h). Lock-free, so
 * concurrent SETs from sibling threads are linearizable and exactly one wins.
 * Context: syscall (task context, IRQs as delivered by the dispatcher).
 */

namespace duetos::arch
{
struct TrapFrame;
}

namespace duetos::subsystems::win32
{

void DoDpiAwareness(arch::TrapFrame* frame);

} // namespace duetos::subsystems::win32
