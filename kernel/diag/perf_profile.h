#pragma once

#include "util/types.h"

/*
 * DuetOS — PMU sample profiler, v0 (plan D3).
 *
 * WHAT
 *   A "perf-record-equivalent" sample profiler. The PMU
 *   counter (the same one the NMI watchdog uses) overflows
 *   every N unhalted-core-cycles; on overflow, the NMI handler
 *   captures the interrupted RIP into a fixed-size ring. An
 *   operator dumps the ring after a workload has run; the
 *   embedded symbol table resolves each RIP to a function
 *   name + offset. The dump is the "where is the kernel
 *   spending its time" answer.
 *
 * SCOPE FOR v0
 *   - Sample storage + dump-walker. Single global ring,
 *     per-CPU upgrade lands with B2 SMP.
 *   - Sampling source: the NMI watchdog's counter-0 overflow
 *     handler (`arch/x86_64/nmi_watchdog.cpp`) records the
 *     interrupted RIP via `PerfRecord` before its pet-counter
 *     check (D3-followup, f71c68bc). The sample period is the
 *     watchdog's period; there is no separate profiling rate.
 *   - Shell `perf dump` (`kernel/shell/shell_debug.cpp`)
 *     walks the ring and symbolises each RIP.
 *   - The heartbeat forwards new samples each beat
 *     (`PerfSnapshotSince`) into the callstack profiler's default
 *     session (`diag/profiler.h`), which feeds the per-beat
 *     `[kheartbeat] perf` summary line.
 *
 * THE RING
 *   Records are 16-byte (rip + tick). 4096 entries × 16 B =
 *   64 KiB BSS, plus a u64 sequence word per slot (32 KiB).
 *   Append is lockless atomic-RMW on the head index plus a
 *   per-slot sequence lock (odd while written, even = ticket
 *   published), same protocol as `event_trace`.
 */

namespace duetos::diag
{

inline constexpr u32 kPerfRingCapacity = 4096;

struct PerfSample
{
    u64 rip;  ///< Interrupted instruction pointer.
    u64 tick; ///< `time::TickCount()` at the moment of capture.
};

/// Append one sample. Lockless atomic-RMW; safe from NMI / IRQ
/// / task context. Wraps on overflow (oldest sample evicted).
/// Designed to be cheap enough to call from inside the PMU NMI
/// handler — one fetch_add, one slot-claim CAS, 2 stores and the
/// publishing seq store. Never waits: a slot another CPU is still
/// writing a lap away drops this sample (it still counts in the total).
void PerfRecord(u64 rip);

/// Total samples ever captured.
u64 PerfTotalSamples();

/// Number of samples currently observable in the ring (capped
/// at `kPerfRingCapacity`).
u32 PerfLiveCount();

/// Walk the newest samples oldest-first. Same snapshot-and-walk shape
/// as `EventTraceSnapshot`: returns the count actually copied. Each
/// slot is read under its sequence lock, so a sample is copied whole
/// or skipped (still being written, overwritten by a newer lap, or
/// rewritten mid-copy); never a rip paired with another sample's tick.
u32 PerfSnapshot(PerfSample* out, u32 out_capacity);

/// Incremental reader for a consumer that polls (the heartbeat's
/// bridge into the callstack profiler's default session). Copies the
/// samples recorded since `*cursor` oldest-first into `out` and
/// advances `*cursor` to the total seen at entry, so each sample is
/// handed to one cursor at most once. When more are pending than
/// `out_capacity` (or than the ring still holds) only the newest are
/// copied. `*cursor` starts at 0; a cursor ahead of the total (after
/// `PerfReset`) restarts from 0. A sample is copied only if its slot
/// still holds that sample, fully published, for the whole copy (the
/// per-slot sequence lock); slots still being written or already
/// overwritten are skipped. Task context; lock-free, no allocation.
u32 PerfSnapshotSince(u64* cursor, PerfSample* out, u32 out_capacity);

/// Reset the ring + total counter back to fresh-boot state.
/// Pairs with no-op init for fault-domain registration:
/// `RestartDriverDomain("perf")` re-baselines the sample ring.
void PerfReset();

/// Boot-time self-test. Synthesises a few samples, asserts
/// counters advance, snapshots the ring, verifies the
/// recorded RIPs come back in order. Panics on mismatch.
void PerfProfileSelfTest();

} // namespace duetos::diag
