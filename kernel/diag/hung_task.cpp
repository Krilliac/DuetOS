/*
 * DuetOS — hung-task detector, v0.
 *
 * See `hung_task.h` for the public contract. This TU owns the
 * walker, per-TID rate-limit slot table, and the self-test.
 *
 * Pattern after Linux's `kernel/hung_task.c`: scan every task,
 * compute "blocked for this long", emit one warning the first
 * time a TID crosses the threshold, suppress repeats. We do
 * NOT (yet) implement the "kill on hang" escalation Linux's
 * `hung_task_panic` sysctl offers — see hung_task.h SCOPE for
 * why (no safe cross-queue detach primitive in v0).
 */

#include "diag/hung_task.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/smp.h"
#include "core/panic.h"
#include "debug/probes.h"
#include "diag/fault_react.h"
#include "diag/fma/ereport.h"
#include "fs/fat32.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "sched/sched.h"
#include "security/fault_domain.h"
#include "util/types.h"

namespace duetos::diag
{

namespace
{

// Per-TID rate-limit slot. Tracks "I've already warned about this
// TID at this tick". Lookup is a linear scan over `kMaxConcurrentHungTracks`
// (32) entries — plenty for the realistic case (one or two
// concurrent hangs at a time during triage), and the constant
// scan cost is negligible compared to the all-tasks walk.
//
// Slot semantics:
//   warned_tid == 0    -> free slot (TID 0 is the boot task, which
//                        is never Blocked, so it's safe to use as
//                        the sentinel).
//   warned_at_tick     -> tick value of the warning. Compare
//                        against the current tick + the rewarm
//                        suppression window to decide "is this
//                        TID still in its quiet period?"
struct HungTaskSlot
{
    u64 warned_tid;
    u64 warned_at_tick;
};

constexpr u32 kMaxConcurrentHungTracks = 32;
constinit HungTaskSlot g_slots[kMaxConcurrentHungTracks] = {};

constinit u64 g_warnings_total = 0;
constinit u64 g_saturation_deferrals_total = 0;
constinit bool g_enabled = true;

// Saturation-progress baseline sampled across consecutive production
// HungTaskTick() heartbeats (F-040 resilience). When CPUs are 100% busy
// (delta_idle == 0), runnable backlog exceeds 2x online CPUs, AND context
// switches are actively advancing (scheduler making forward progress), a
// blocked task may simply be waiting on a CPU-starved runnable waker rather
// than a genuine deadlock. Under that condition we apply a bounded 2x grace
// threshold so transient saturation spikes do not false-fire while genuine
// deadlocks (>= 2x threshold, or any hang when ctx switches stall) still fire.
struct SaturationBaseline
{
    u64 prev_total_ticks;
    u64 prev_idle_ticks;
    u64 prev_context_switches;
    u64 last_now_ticks;
    bool primed;
};
constinit SaturationBaseline g_sat_baseline = {};

bool ObserveSaturationProgress(u64 now_ticks, const sched::SchedStats& cur, u64 online_cpus)
{
    const u64 cpus = (online_cpus == 0) ? 1u : online_cpus;
    bool saturated_progress = false;
    if (g_sat_baseline.primed && cur.total_ticks > g_sat_baseline.prev_total_ticks &&
        cur.idle_ticks >= g_sat_baseline.prev_idle_ticks &&
        cur.context_switches >= g_sat_baseline.prev_context_switches)
    {
        const u64 delta_idle = cur.idle_ticks - g_sat_baseline.prev_idle_ticks;
        const u64 delta_ctx = cur.context_switches - g_sat_baseline.prev_context_switches;
        const bool cpu_fully_busy = (delta_idle == 0);
        const bool sched_progressing = (delta_ctx > 0);
        const bool runnable_backlog = (cur.tasks_live > cpus * 2u);
        saturated_progress = cpu_fully_busy && sched_progressing && runnable_backlog;
    }
    g_sat_baseline.prev_total_ticks = cur.total_ticks;
    g_sat_baseline.prev_idle_ticks = cur.idle_ticks;
    g_sat_baseline.prev_context_switches = cur.context_switches;
    g_sat_baseline.last_now_ticks = now_ticks;
    g_sat_baseline.primed = true;
    return saturated_progress;
}

// Bounded stack-buffer cap for one walker pass. 32 is enough for
// every realistic concurrent-hang scenario at v0 task counts
// (typically <30 live tasks). A larger workload still gets one
// pass's worth of coverage per beat; the next beat picks up the
// rest. Avoids allocating on the heartbeat path.
constexpr u64 kMaxBlockedSnapshotEntries = 32;

// True while HungTaskSelfTest is driving its synthetic stretch
// of the state machine. The walker still runs (the test relies
// on it firing the warning), but if a stray production scan
// landed on the same beat it would see the same synthetic
// snapshot and double-fire. Gating ensures the walker is
// effectively single-tenant for the self-test window.
constinit bool g_self_test_in_progress = false;

// Look up or claim a slot for `tid`. Returns nullptr only if all 32 slots
// are actively suppressing distinct TIDs within their re-warm window.
// Reclaims expired slots so long-running saturated workloads cannot
// permanently fill the tracker and drop future genuine deadlocks.
HungTaskSlot* FindOrClaimSlot(u64 tid, u64 now_ticks)
{
    if (tid == 0)
    {
        return nullptr;
    }
    HungTaskSlot* free_slot = nullptr;
    HungTaskSlot* expired_slot = nullptr;
    for (u32 i = 0; i < kMaxConcurrentHungTracks; ++i)
    {
        if (g_slots[i].warned_tid == tid)
        {
            return &g_slots[i];
        }
        if (free_slot == nullptr && g_slots[i].warned_tid == 0)
        {
            free_slot = &g_slots[i];
        }
        else if (expired_slot == nullptr && g_slots[i].warned_tid != 0 && now_ticks >= g_slots[i].warned_at_tick &&
                 (now_ticks - g_slots[i].warned_at_tick) >= kHungTaskRewarmSuppressionTicks)
        {
            expired_slot = &g_slots[i];
        }
    }
    if (free_slot != nullptr)
    {
        return free_slot;
    }
    if (expired_slot != nullptr)
    {
        expired_slot->warned_tid = 0;
        expired_slot->warned_at_tick = 0;
        return expired_slot;
    }
    return nullptr;
}

// Internal one-shot walker shared by the production path and the
// self-test. Returns the number of warnings emitted during this
// invocation so the self-test can assert on it without racing
// the global counter.
//
// `threshold` is the base gate on `stuck_for`. When `saturated_progress` is
// true (100% CPU busy + runnable backlog + advancing context switches), a
// bounded 2x grace threshold is applied so transient F-040 waker starvation
// does not false-trigger while genuine deadlocks still fire past 2x.
u64 TickInternal(u64 now_ticks, u64 threshold, bool saturated_progress)
{
    if (now_ticks == 0 || threshold == 0)
    {
        return 0;
    }

    const u64 effective_threshold =
        saturated_progress ? ((threshold <= (~u64{0} / 2u)) ? (threshold * 2u) : ~u64{0}) : threshold;

    sched::SchedBlockedTaskInfo snapshot[kMaxBlockedSnapshotEntries];
    const u64 count = sched::SchedSnapshotBlockedTasks(snapshot, kMaxBlockedSnapshotEntries);

    u64 emitted = 0;
    for (u64 i = 0; i < count; ++i)
    {
        const sched::SchedBlockedTaskInfo& info = snapshot[i];

        // Zero or future block-start anchor means the tick counter
        // wrapped or the snapshot was taken right as a task entered
        // Blocked — either way, "stuck for negative ticks" is
        // nonsense; skip.
        if (info.block_start_tick == 0 || info.block_start_tick > now_ticks)
        {
            continue;
        }
        const u64 stuck_for = now_ticks - info.block_start_tick;
        if (stuck_for < effective_threshold)
        {
            if (saturated_progress && stuck_for >= threshold)
            {
                __atomic_add_fetch(&g_saturation_deferrals_total, 1, __ATOMIC_RELAXED);
            }
            continue;
        }

        HungTaskSlot* slot = FindOrClaimSlot(info.id, now_ticks);
        if (slot == nullptr)
        {
            continue;
        }
        const bool already_tracked = (slot->warned_tid == info.id);
        const bool inside_suppression = already_tracked && (now_ticks >= slot->warned_at_tick) &&
                                        (now_ticks - slot->warned_at_tick < kHungTaskRewarmSuppressionTicks);
        if (inside_suppression)
        {
            continue;
        }

        slot->warned_tid = info.id;
        slot->warned_at_tick = now_ticks;
        __atomic_add_fetch(&g_warnings_total, 1, __ATOMIC_RELAXED);
        ++emitted;

        // Identity line — emitted BEFORE FaultReactDispatch's
        // bare `val=<tid>` warning so a log reader sees task
        // name + stuck-ticks alongside each other. Mirror the
        // soft-lockup detector's shape so an operator parsing
        // either subsystem's lines sees the same field order.
        {
            arch::SerialLineGuard guard;
            arch::SerialWrite("[hung-task] task blocked tid=");
            arch::SerialWriteHex(info.id);
            arch::SerialWrite(" name=\"");
            arch::SerialWrite(info.name != nullptr ? info.name : "<unknown>");
            arch::SerialWrite("\" stuck_ticks=");
            arch::SerialWriteHex(stuck_for);
            arch::SerialWrite("\n");
        }

        // Name the FAT32 driver-mutex holder alongside the waiter. When
        // tasks pile up behind the filesystem the blocked task is often
        // an innocent waiter and the HOLDER is the bug. Emitted only on
        // an already-firing report, so a healthy boot prints nothing extra.
        u64 fs_owner_tid = 0;
        u64 fs_acquire_rip = 0;
        ::duetos::fs::fat32::Fat32DriverLockOwner(&fs_owner_tid, &fs_acquire_rip);
        if (fs_owner_tid != ~u64{0})
        {
            arch::SerialLineGuard guard;
            arch::SerialWrite("[hung-task]   fat32 driver mutex held by tid=");
            arch::SerialWriteHex(fs_owner_tid);
            arch::SerialWrite(" acquired_at=");
            arch::SerialWriteHex(fs_acquire_rip);
            arch::SerialWrite("\n");
        }

        // Fire the probe so an attached GDB can break on
        // `duetos::debug::ProbeFire` and inspect the offending
        // task's stack. Passing the TID lets the probe-ring entry
        // identify the task at panic time.
        KBP_PROBE_V(::duetos::debug::ProbeId::kHungTaskDetected, info.id);

        // Route through FaultReactDispatch with HungTask so the
        // per-domain policy + kernel-owned floor get a say. Domain
        // is invalid (the detector doesn't bind a domain to the
        // generic "task X is stuck" signal) — the dispatcher
        // decays RestartDomain to Continue for invalid domains,
        // matching the v0 observational policy.
        FaultEvidence ev = {};
        ev.source = "diag/hung-task";
        ev.kind = FaultKind::HungTask;
        ev.severity = FaultSeverity::Degraded;
        ev.attempt_count = 0;
        ev.faulting_rip = 0;
        ev.aux = info.id;
        (void)FaultReactDispatch(::duetos::core::kFaultDomainInvalid, ev);

        // FMA bridge: emit an ereport so the diagnosis engine can
        // correlate repeated hung-task warnings across time. The
        // correlation key is the TID (which the engine can roll up
        // by; a repeated hang on the same TID is more diagnostic
        // than a sequence of distinct TIDs). aux carries stuck_for.
        ::duetos::diag::fma::EreportPost(::duetos::diag::fma::EreportClass::HungTask,
                                         ::duetos::diag::fma::EreportSeverity::Degraded, info.id, stuck_for, 0,
                                         "diag.hungtask");
    }
    return emitted;
}

} // namespace

void HungTaskTick()
{
    if (!g_enabled)
    {
        return;
    }
    // The self-test drives TickInternal directly; if the
    // production path fires at the same beat it would land a
    // second warning on the same synthetic TID. The self-test
    // is bounded and runs once at boot, so the gate isn't
    // load-bearing on the hot path — it's the same defensive
    // shape soft-lockup uses for its synthetic state.
    if (g_self_test_in_progress)
    {
        return;
    }
    const u64 now_ticks = sched::SchedNowTicks();
    if (now_ticks == 0)
    {
        return;
    }
    // Guard against non-monotonic / regressed tick readings before computing
    // unsigned stuck durations.
    if (g_sat_baseline.primed && now_ticks < g_sat_baseline.last_now_ticks)
    {
        g_sat_baseline.last_now_ticks = now_ticks;
        return;
    }
    const sched::SchedStats stats = sched::SchedStatsRead();
    const bool saturated_progress = ObserveSaturationProgress(now_ticks, stats, arch::SmpCpusOnline());
    (void)TickInternal(now_ticks, kHungTaskThresholdTicks, saturated_progress);
}

void HungTaskDisable()
{
    g_enabled = false;
}

void HungTaskEnable()
{
    // Reset the slot table so a re-enable after a quiet period
    // doesn't leave stale "still-suppressed" entries that
    // permanently shadow the next legitimate hang. Same shape
    // as `SoftLockupEnable`.
    for (u32 i = 0; i < kMaxConcurrentHungTracks; ++i)
    {
        g_slots[i].warned_tid = 0;
        g_slots[i].warned_at_tick = 0;
    }
    g_enabled = true;
}

u64 HungTaskWarningsEmitted()
{
    return __atomic_load_n(&g_warnings_total, __ATOMIC_RELAXED);
}

namespace
{

// Self-test fixture: a task that blocks on its private WaitQueue
// forever. The self-test spawns one, waits for it to actually
// reach the Blocked state, rewinds its `block_start_tick` into
// the past, runs the detector, asserts a warning, then signals
// the task to exit so we don't leak.
struct SelfTestFixture
{
    sched::WaitQueue wq;
    u32 entered_block;
    u32 please_exit;
    u32 exited;
    u32 refs;
};

void ReleaseSelfTestFixture(SelfTestFixture* fx)
{
    if (fx == nullptr)
        return;
    if (__atomic_sub_fetch(&fx->refs, 1u, __ATOMIC_ACQ_REL) == 0u)
    {
        mm::KFree(fx);
    }
}

constexpr const char* kSelfTestTaskName = "hung-task-selftest-victim";

[[noreturn]] void SelfTestVictimMain(void* arg)
{
    auto* fx = static_cast<SelfTestFixture*>(arg);
    // Block UNTIMED on the fixture's wait queue. Untimed is
    // crucial -- a timed wait would have the victim flipping
    // Blocked<->Ready repeatedly, racing with the test driver's
    // snapshot + rewind. With untimed blocking, the victim
    // stays in Blocked state until the driver explicitly calls
    // `WaitQueueWakeAll(&fx->wq)` during teardown. The Cli/Sti
    // bracket is the standard WaitQueue "check condition then
    // block" race closer.
    while (__atomic_load_n(&fx->please_exit, __ATOMIC_ACQUIRE) == 0u)
    {
        arch::Cli();
        if (__atomic_load_n(&fx->please_exit, __ATOMIC_ACQUIRE) != 0u)
        {
            arch::Sti();
            break;
        }
        __atomic_store_n(&fx->entered_block, 1u, __ATOMIC_RELEASE);
        sched::WaitQueueBlock(&fx->wq);
        arch::Sti();
    }
    __atomic_store_n(&fx->exited, 1u, __ATOMIC_RELEASE);
    ReleaseSelfTestFixture(fx);
    sched::SchedExit();
}

} // namespace

void HungTaskSelfTest()
{
    arch::SerialWrite("[hung-task] self-test: state machine + threshold + rate limit\n");

    g_self_test_in_progress = true;

    // Snapshot the warnings counter so we can assert on the
    // delta -- other subsystems writing to it would otherwise
    // make the asserts brittle.
    const u64 saved_warnings = __atomic_load_n(&g_warnings_total, __ATOMIC_RELAXED);

    // Reserve the first slot, then clear the rest so a prior
    // session's residue can't hide our synthetic TID. (Boot-time
    // the slots are zero anyway; the save/restore makes the test
    // re-runnable from a shell command later.)
    for (u32 i = 0; i < kMaxConcurrentHungTracks; ++i)
    {
        g_slots[i].warned_tid = 0;
        g_slots[i].warned_at_tick = 0;
    }

    // Heap-allocate the shared fixture with an explicit 2-owner refcount
    // (driver + victim) so even if the victim is slow to wake/exit on a
    // busy system, it can never touch a freed stack frame.
    auto* fx = static_cast<SelfTestFixture*>(mm::KMalloc(sizeof(SelfTestFixture)));
    if (fx == nullptr)
    {
        g_self_test_in_progress = false;
        arch::SerialWrite("[hung-task] self-test: SKIPPED (KMalloc failed)\n");
        return;
    }
    fx->wq = sched::WaitQueue{};
    fx->entered_block = 0u;
    fx->please_exit = 0u;
    fx->exited = 0u;
    fx->refs = 2u;

    // Spawn the victim. SchedCreate puts it on the runqueue Ready;
    // we yield until it actually reaches the Blocked state.
    const sched::TaskCreateResult victim = sched::SchedCreate(&SelfTestVictimMain, fx, kSelfTestTaskName);
    if (!victim.created)
    {
        // SchedCreate logs its own failure; bail without panic so
        // a release build under memory pressure doesn't take the
        // box down for a self-test miss. Self-test contract is
        // "panic on the gating-logic-wrong path" -- a resource
        // failure here is not a gating bug.
        mm::KFree(fx);
        g_self_test_in_progress = false;
        arch::SerialWrite("[hung-task] self-test: SKIPPED (SchedCreate failed)\n");
        return;
    }

    // Pump until the victim is actually observable in the
    // Blocked state via the same walker the detector uses.
    // `entered_block` flips to true BEFORE the victim calls
    // WaitQueueBlock, so trusting that flag races the victim's
    // own Running→Blocked transition; the snapshot is the
    // authoritative answer. Yields alone are no measure of time: on
    // a busy host the virtual CPU can lose more than all of them take.
    // So sleep tick by tick after them, for up to 2 s; the bound
    // keeps a regression in the scheduler from hanging the boot here.
    constexpr u32 kYieldRounds = 4096;
    constexpr u32 kSleepRounds = 200;
    const u64 victim_tid = victim.tid;
    bool victim_seen_blocked = false;
    for (u32 i = 0; i < kYieldRounds + kSleepRounds && !victim_seen_blocked; ++i)
    {
        if (i < kYieldRounds)
            sched::SchedYield();
        else
            sched::SchedSleepTicks(1);
        sched::SchedBlockedTaskInfo probe_buf[kMaxBlockedSnapshotEntries];
        const u64 probe_count = sched::SchedSnapshotBlockedTasks(probe_buf, kMaxBlockedSnapshotEntries);
        for (u64 j = 0; j < probe_count; ++j)
        {
            if (probe_buf[j].id == victim_tid)
            {
                victim_seen_blocked = true;
                break;
            }
        }
    }
    if (!victim_seen_blocked)
    {
        core::Panic("diag/hung-task", "self-test: victim never reached Blocked state");
    }

    // Backdoor: rewind the victim's block_start_tick to a small
    // value so `now - block_start_tick` exceeds the self-test's
    // (deliberately tiny) threshold. We don't need to push the
    // anchor as far back as the production threshold because the
    // self-test threshold is set below to a small constant —
    // saving us from depending on the boot tick counter actually
    // being large enough to subtract the production 30 s from.
    const u64 rewind_delta = 200;
    const u64 tweaked = sched::SchedSelftestRewindBlockStart(kSelfTestTaskName, rewind_delta);
    if (tweaked == 0)
    {
        core::Panic("diag/hung-task", "self-test: selftest backdoor did not find the victim");
    }

    // First detector pass. At boot-time the system has several
    // legitimately-long-blocked tasks too (kbd-reader, mouse-
    // reader, xhci-hid-poll, reaper — anything that parks on a
    // wait queue for the duration of a quiet QEMU boot crosses
    // the 30 s threshold by the time the self-test runs). The
    // detector correctly flags every one of them. Assert
    // "at least one warning fired" — the precise number
    // depends on which boot phase the self-test lands in. The
    // global warning counter advancing by ≥1 plus a non-empty
    // post-pass slot table together prove the threshold +
    // dispatch path are wired correctly. Combined with the
    // second pass's "zero re-warns" check below, this also
    // proves the per-TID rate limit works (a broken rate limit
    // would let the second pass re-fire the same TIDs).
    // Use a small per-call threshold so the test doesn't depend
    // on the boot tick counter reaching the production 30 s
    // mark. The rewind above subtracted 200 ticks from `now`, so
    // any threshold ≤ 200 will trigger the warning for the
    // victim. The boot-time long-blocked tasks (reaper,
    // usershell) are usually far below it. On a slow boot one may be
    // above, and is then warned about too: the checks below ask about
    // the victim only.
    const u64 selftest_threshold = 100;
    const u64 now = sched::SchedNowTicks();
    const auto victim_was_warned_about = [victim_tid]()
    {
        for (u32 i = 0; i < kMaxConcurrentHungTracks; ++i)
        {
            if (g_slots[i].warned_tid == victim_tid)
                return true;
        }
        return false;
    };

    // F-040 saturation tolerance check: with victim stuck ~200 ticks, a
    // saturated-but-progressing system with threshold=150 applies a 2x grace
    // window (300 ticks) and defers the transient warning instead of firing.
    if (TickInternal(0, selftest_threshold, /*saturated_progress=*/false) != 0)
    {
        core::Panic("diag/hung-task", "self-test: zero now_ticks was not skipped");
    }
    (void)TickInternal(now, 150, /*saturated_progress=*/true);
    if (victim_was_warned_about())
    {
        core::Panic("diag/hung-task", "self-test: saturated-progress grace did not defer transient block");
    }

    const u64 emitted_first = TickInternal(now, selftest_threshold, /*saturated_progress=*/false);
    if (emitted_first < 1)
    {
        core::Panic("diag/hung-task", "self-test: first pass emitted no warnings");
    }
    if (__atomic_load_n(&g_warnings_total, __ATOMIC_RELAXED) <= saved_warnings)
    {
        core::Panic("diag/hung-task", "self-test: global warning counter did not advance");
    }
    // Confirm OUR victim was warned about by checking its TID
    // appears in the slot table. Without this check, an
    // implementation bug that filtered our victim out of the
    // snapshot but warned about the system tasks would still
    // pass the >=1 emitted check.
    if (!victim_was_warned_about())
    {
        core::Panic("diag/hung-task", "self-test: victim TID was not slotted after first pass");
    }

    // Second detector pass on the same tick: expect zero new
    // warnings (the per-TID rate limit suppresses the re-warn
    // for every TID we already slotted). Rewind again — the
    // production walker may have run between the two passes
    // (heartbeat-driven) and the wake path clears
    // block_start_tick on a re-block cycle, so re-prime the
    // anchor. The rate-limit lookup is on the TID and doesn't
    // depend on the anchor.
    (void)sched::SchedSelftestRewindBlockStart(kSelfTestTaskName, rewind_delta);
    const u64 emitted_second = TickInternal(now, selftest_threshold, /*saturated_progress=*/false);
    if (emitted_second != 0)
    {
        core::Panic("diag/hung-task", "self-test: rate limit failed (re-warned)");
    }

    // Tell the victim to exit, kick its wait queue, and wait (bounded) for
    // the victim to observe please_exit and release its fixture reference.
    // Even if the victim lags past the yield bound, the refcounted heap
    // fixture stays valid until the victim exits and drops its own ref.
    __atomic_store_n(&fx->please_exit, 1u, __ATOMIC_RELEASE);
    for (u32 i = 0; i < 1024u && __atomic_load_n(&fx->exited, __ATOMIC_ACQUIRE) == 0u; ++i)
    {
        (void)sched::WaitQueueWakeAll(&fx->wq);
        sched::SchedYield();
    }
    ReleaseSelfTestFixture(fx);

    // Clear the slot table so the per-TID rate limit doesn't
    // carry forward into the production walker — production
    // expects an empty table at the start of its first pass.
    for (u32 i = 0; i < kMaxConcurrentHungTracks; ++i)
    {
        g_slots[i].warned_tid = 0;
        g_slots[i].warned_at_tick = 0;
    }

    g_self_test_in_progress = false;

    arch::SerialWrite("[hung-task] self-test OK (threshold + rate limit + probe).\n");
}

} // namespace duetos::diag
