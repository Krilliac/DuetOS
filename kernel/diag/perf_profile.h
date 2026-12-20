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
 *   - Sample storage + dump-walker. Single global ring shared by
 *     every CPU; each sample records the CPU it was taken on.
 *   - Sampling source: the NMI watchdog's counter-0 overflow
 *     handler (`arch/x86_64/nmi_watchdog.cpp`) records the
 *     interrupted RIP, the CPU id, the owning PID and a bounded
 *     frame-pointer caller chain via `PerfRecord` before its
 *     pet-counter check. The sample period is the watchdog's
 *     period; there is no separate profiling rate.
 *   - Shell `perf dump` (`kernel/shell/shell_debug.cpp`)
 *     walks the ring and symbolises each RIP and its callers.
 *   - The heartbeat forwards new samples each beat
 *     (`PerfSnapshotSince` + `profiler::ProfilerIngestPerfSamples`)
 *     into the callstack profiler's default session
 *     (`diag/profiler.h`) with cpu, pid and [rip, callers...]
 *     frames; that session feeds the per-beat `[kheartbeat] perf`
 *     summary line.
 *
 * THE RING
 *   Records are 80 bytes (rip, tick, cpu_id, pid, caller_count
 *   and up to kPerfMaxCallers return addresses). 1024 entries x
 *   80 B = 80 KiB BSS, plus a u64 sequence word per slot (8 KiB),
 *   below the old 4096 x 16 B layout's 96 KiB. The bridge takes at
 *   most profiler::kProfilerMaxSamples (256) per beat, so 1024
 *   slots hold four beats of history. Append is lockless
 *   atomic-RMW on the head index plus a per-slot sequence lock (odd
 *   while written, even = ticket published), same protocol as
 *   `event_trace`; every field is stored and loaded word-wise with
 *   relaxed atomics between the two sequence checks.
 */

namespace duetos::diag
{

inline constexpr u32 kPerfRingCapacity = 1024;

/// Return addresses captured above the interrupted RIP. Bounded so the
/// NMI-time walk is O(1) and a ring slot stays 80 bytes.
inline constexpr u32 kPerfMaxCallers = 6;

struct PerfSample
{
    u64 rip;                      ///< Interrupted instruction pointer (frame 0).
    u64 tick;                     ///< `time::TickCount()` at the moment of capture.
    u32 cpu_id;                   ///< CPU the PMU overflow fired on.
    u32 pid;                      ///< Owning process of the interrupted task; 0 = kernel thread / none.
    u32 caller_count;             ///< Valid entries in `callers` (0..kPerfMaxCallers).
    u32 reserved;                 ///< Always 0.
    u64 callers[kPerfMaxCallers]; ///< Return addresses, innermost first; unused entries are 0.
};
static_assert(sizeof(PerfSample) == 80, "perf ring slot layout");

/// Append one sample. Lockless atomic-RMW; safe from NMI / IRQ
/// / task context. Wraps on overflow (oldest sample evicted).
/// Designed to be cheap enough to call from inside the PMU NMI
/// handler: one fetch_add, one slot-claim CAS, 11 relaxed stores and
/// the publishing seq store. `callers` may be nullptr when
/// `caller_count` is 0; counts above kPerfMaxCallers are clamped.
/// Never waits: a slot another CPU is still writing a lap away drops
/// this sample (it still counts in the total). rip == 0 is dropped.
void PerfRecord(u64 rip, u32 cpu_id, u32 pid, const u64* callers, u32 caller_count);

/// Bounded saved-rbp walk for the NMI sampler. Starting at `rbp`, writes
/// up to `cap` return addresses into `out`, innermost first, and returns
/// the count. It reads only 16-byte frames [rbp, rbp + 16) that lie
/// inside [lo, hi), are 8-byte aligned and sit strictly above the
/// previous frame, so the caller decides which memory may be touched:
/// pass a range that is fully mapped and the walk cannot fault. It stops
/// at the first return address outside [text_lo, text_hi): when the
/// interrupted code was not maintaining a frame pointer (an asm stub, a
/// prologue) rbp is an arbitrary value and its "return address" is not
/// kernel text. Pure; no locks, no allocation.
inline u32 PerfWalkFramePointers(u64 rbp, u64 lo, u64 hi, u64 text_lo, u64 text_hi, u64* out, u32 cap)
{
    u32 n = 0;
    if (out == nullptr || hi < lo || hi - lo < 16u)
    {
        return 0;
    }
    while (n < cap)
    {
        if ((rbp & 7u) != 0 || rbp < lo || rbp > hi - 16u)
        {
            break;
        }
        const volatile u64* frame = reinterpret_cast<const volatile u64*>(rbp);
        const u64 next_rbp = frame[0];
        const u64 ret = frame[1];
        if (ret < text_lo || ret >= text_hi)
        {
            break; // not a kernel return address: rbp was not a frame pointer here
        }
        out[n++] = ret;
        if (next_rbp <= rbp)
        {
            break; // the chain must grow toward the stack top; anything else is garbage or a loop
        }
        rbp = next_rbp;
    }
    return n;
}

/// Samples captured since boot or the last PerfReset.
u64 PerfTotalSamples();

/// Number of samples currently observable in the ring (capped
/// at `kPerfRingCapacity`).
u32 PerfLiveCount();

/// Walk the newest samples oldest-first. Same snapshot-and-walk shape
/// as `EventTraceSnapshot`: returns the count actually copied. Each
/// slot is read under its sequence lock, so a sample is copied whole
/// or skipped (still being written, overwritten by a newer lap, or
/// rewritten mid-copy); never fields from two different samples.
u32 PerfSnapshot(PerfSample* out, u32 out_capacity);

/// Incremental reader for a consumer that polls (the heartbeat's
/// bridge into the callstack profiler's default session). Copies the
/// samples recorded since `*cursor` oldest-first into `out` and
/// advances `*cursor` to the total seen at entry, so each sample is
/// handed to one cursor at most once. When more are pending than
/// `out_capacity` (or than the ring still holds) only the newest are
/// copied. `*cursor` is a raw sample ticket and starts at 0; samples
/// from before the last `PerfReset` are never returned. A sample is copied only if its slot
/// still holds that sample, fully published, for the whole copy (the
/// per-slot sequence lock); slots still being written or already
/// overwritten are skipped. Task context; lock-free, no allocation.
u32 PerfSnapshotSince(u64* cursor, PerfSample* out, u32 out_capacity);

/// Logically empty the ring (PerfTotalSamples reads 0 again). Safe
/// while the PMU NMI writer runs: sample tickets are never reused, the
/// reset only hides every sample claimed before it.
/// Pairs with no-op init for fault-domain registration:
/// `RestartDriverDomain("perf")` re-baselines the sample ring.
void PerfReset();

/// Boot-time self-test. Synthesises a few samples, asserts
/// counters advance, snapshots the ring, verifies the
/// recorded RIPs come back in order (panics on mismatch), finds a
/// sentinel sample among the newest and checks its cpu / pid / callers
/// round-trip, and walks a known three-frame chain of its own stack
/// (prints `[perf-selftest] FAIL (...)` + kBootSelftestFail on a miss,
/// e.g. a build without frame pointers). Never resets the ring: a live
/// PMU writer may be sampling while it runs.
void PerfProfileSelfTest();

} // namespace duetos::diag
