#pragma once

#include "util/types.h"

/*
 * DuetOS - scheduler benchmark.
 *
 * Measures, inside the running guest, the three numbers a scheduler change is
 * judged by:
 *   - idle:  context switches, scheduler passes and FPU saves/restores per
 *            second while nothing is asked of the machine;
 *   - wake:  how long a task waits to run after it is woken from a CPU that
 *            stays busy (p50 / p99 / max);
 *   - load:  per-CPU busy time and work done by four CPU-bound tasks.
 *
 * Reached two ways: `bench sched` in the shell, and `stress=sched` on the
 * kernel command line (tools/qemu/run-stress.sh sched) for a headless run.
 *
 * Context: kernel task context only; it sleeps. One run at a time.
 */

namespace duetos::core::diag
{

/// Receives one complete, newline-terminated result line.
using SchedBenchLineFn = void (*)(const char* line);

/// Run every phase and report through `emit`. `secs` is the length of the idle
/// and load windows. Returns false if a run is already in progress or a worker
/// task could not be created.
bool SchedBenchRun(u32 secs, SchedBenchLineFn emit);

} // namespace duetos::core::diag
