#pragma once

#include "util/types.h"

/*
 * DuetOS — SMP synchronization & IPC concurrency stress self-test
 * (B2-followup Step 4).
 *
 * Exercises four concurrency primitives end-to-end at boot (both UP and SMP):
 *   1. `sync::RwLock`          — multi-reader / multi-writer invariant check.
 *   2. `sync::SeqLock`         — concurrent writer + optimistic reader retries.
 *   3. `sync::SpinLockTryGuard`— fail-fast & bounded try-acquire contention +
 *                                self-deadlock (`ErrorCode::Deadlock`) safety.
 *   4. `ipc::MessageRing` + `ipc::VersionedPayload` — concurrent producer /
 *                                consumer enqueue, backpressure, peek,
 *                                copy-out, validation, and commit.
 *
 * Every wait loop is strictly tick-bounded so the self-test never hangs UP or
 * SMP boots. Non-panicking: emits `[smp-sync-stress] PASS ...` or `FAIL ...`
 * (+ `ProbeId::kBootSelftestFail` on failure).
 */

namespace duetos::diag
{

struct SmpSyncStressStats
{
    u32 rwlock_reads;
    u32 rwlock_writes;
    u32 seqlock_reads;
    u32 seqlock_writes;
    u32 seqlock_retries;
    u32 spinlock_try_acquired;
    u32 spinlock_try_declined;
    u32 ipc_enqueued;
    u32 ipc_consumed;
    u32 ipc_payload_validated;
    u32 online_cpus;
    bool passed;
    u8 _pad[3];
};

/// Run the bounded boot-time SMP synchronization & IPC stress suite.
/// Must be called after `sched::SchedStartReaper` (and after `SmpStartAps`
/// when running on SMP so workers spread across online CPUs).
void SmpSyncStressSelfTest();

/// Read the metrics recorded by the most recent `SmpSyncStressSelfTest()` run.
SmpSyncStressStats SmpSyncStressLastStats();

} // namespace duetos::diag
