#include "diag/heartbeat.h"

#include "arch/x86_64/serial.h"
#include "arch/x86_64/smp.h"
#include "drivers/iommu/iommu.h"
#include "drivers/pci/pci_aer.h"
#include "drivers/storage/ahci.h"
#include "drivers/storage/nvme.h"
#include "drivers/usb/xhci.h"
#include "drivers/watchdog/watchdog.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "sched/sched.h"
#include "subsystems/translation/translate.h"
#include "fs/boot_slot.h"
#include "fs/fat32.h" // Fat32BeginBestEffort — the heartbeat must not block on I/O
#include "fs/installer.h"
#include "fs/updater.h"
#include "fs/ramfs.h"
#include "security/fault_domain.h"
#include "log/klog.h"
#include "core/boot_cmdline.h"
#include "core/panic.h"
#include "debug/probes.h"
#include "diag/fault_react.h"
#include "diag/fma/diagnose.h"
#include "diag/fma/ereport.h"
#include "diag/hung_task.h"
#include "diag/kstat.h"
#include "diag/perf_profile.h"
#include "diag/perf_report.h"
#include "diag/runtime_checker.h"
#include "diag/wake_rate.h"

namespace duetos::core
{

namespace
{

// Heartbeat interval in timer ticks. 100 Hz * 5 s = 500 ticks. Long
// enough that boot noise doesn't overwhelm the first few heartbeats;
// short enough that a hang in (say) the reaper is obvious within a
// couple of beats.
constexpr u64 kHeartbeatTicks = 500;
constexpr u64 kTimerHz = 100;

// A/B boot-slot accounting step, run from the heartbeat thread. Phase 1
// (`confirm_healthy == false`) charges this boot's attempt against an
// in-flight install; phase 2 confirms the running slot healthy. Both
// load the persisted /boot/duetos-slot.cfg first and reconcile it with
// the slot the bootloader booted (`slot=` on the cmdline), so the
// anti-rollback epoch and the pending record survive every boot (the
// in-RAM state is only Default() plus the cmdline slot). Persistence
// goes through `installer::PersistSlotState`, which also regenerates
// grub.cfg so `set default` follows the record.
//
// Returns true when the step is done (persisted, nothing to persist, or
// it cannot persist at all: no slot record anywhere, read-only ESP, unknown
// running slot, or a write error that persisted across
// kBootSlotPersistAttempts beats), false when it should be retried on the
// next beat (volume lock contended, a write error with retries left, or a
// slot record whose ESP the system-volume selection did not pick).
constexpr u32 kBootSlotPersistAttempts = 3;

// Set once this boot's attempt is charged (or cannot be charged at all);
// written by BootSlotChargeEarly on the boot thread before the heartbeat
// thread exists, then owned by the heartbeat thread.
constinit bool g_boot_attempt_charged = false;

// One boot-slot transition, or a re-persist of the one already computed.
// PersistSlotState writes the slot record before grub.cfg and the flush, so
// after a persist failure the ESP may already hold the charged record:
// re-running UpdaterBeginBootAttempt would reload it and charge another try
// (three failed beats would burn the whole budget). Instead the computed
// record is kept in `*retry_state` and only re-persisted, never re-derived.
// `*retry_pending` is owned by the caller (cleared when it gives up).
::duetos::fs::updater::UpdateStatus BootSlotTransition(const ::duetos::fs::fat32::Volume* vol,
                                                       ::duetos::fs::boot_slot::Slot cmdline_slot, bool confirm_healthy,
                                                       bool* retry_pending, ::duetos::fs::boot_slot::State* retry_state,
                                                       ::duetos::fs::boot_slot::State* st)
{
    namespace upd = ::duetos::fs::updater;
    upd::UpdateStatus rc;
    if (*retry_pending)
    {
        *st = *retry_state;
        rc = upd::UpdaterPersistBootSlotState(vol, *retry_state);
    }
    else
    {
        rc = confirm_healthy ? upd::UpdaterConfirmBootHealthy(vol, cmdline_slot, st)
                             : upd::UpdaterBeginBootAttempt(vol, cmdline_slot, st);
    }
    *retry_pending = rc == upd::UpdateStatus::PersistStateFailed && vol != nullptr;
    if (*retry_pending)
        *retry_state = *st;
    return rc;
}

// No writable ESP was selected for the boot-slot record. Returns true for a
// read-only ESP (it cannot persist at all: one WARN, done) and for a dev / ISO
// boot (no volume carries a slot record: the state lives in RAM, nothing to
// charge). Returns false -- not charged, not confirmable, retried on the next
// beat and on the next boot -- when a slot record exists but the system-volume
// selection did not pick its ESP (ambiguous, no match, a legacy ESP without the
// record at migration, or a late device not yet re-selected); the record is
// left untouched. The scan does FAT32 I/O, so it takes the same bounded lock as
// the persist path: the heartbeat must never block on storage.
bool BootSlotNoVolumeHandled()
{
    const ::duetos::fs::fat32::Volume* esp = nullptr;
    const auto esp_st = ::duetos::fs::fat32::Fat32TryAcquireEspVolume(::duetos::fs::fat32::kFat32BestEffortTicks, &esp);
    if (esp_st == ::duetos::fs::fat32::Fat32TryStatus::Busy)
        return false;
    if (esp_st == ::duetos::fs::fat32::Fat32TryStatus::Ok)
    {
        ::duetos::fs::fat32::Fat32EndBestEffortForVolume(esp);
        return false;
    }
    if (esp_st == ::duetos::fs::fat32::Fat32TryStatus::ReadOnly)
    {
        static constinit bool s_read_only_logged = false;
        if (!s_read_only_logged)
        {
            s_read_only_logged = true;
            Log(LogLevel::Warn, "kheartbeat", "boot-slot: selected ESP is read-only; slot state kept in RAM only");
        }
        return true;
    }
    bool layout_present = false;
    if (!::duetos::fs::installer::BootSlotLayoutPresentBestEffort(::duetos::fs::fat32::kFat32BestEffortTicks,
                                                                  &layout_present))
        return false;
    if (!layout_present)
        return true;
    static constinit bool s_unselected_logged = false;
    if (!s_unselected_logged)
    {
        s_unselected_logged = true;
        Log(LogLevel::Warn, "kheartbeat",
            "boot-slot: slot record present but no ESP selected; attempt not charged, record untouched");
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSlotEspUnselected, 1);
    }
    return false;
}

bool BootSlotStep(bool confirm_healthy)
{
    namespace bs = ::duetos::fs::boot_slot;
    namespace upd = ::duetos::fs::updater;
    // The cmdline `slot=` the boot path latched (one parser for the
    // heartbeat, `update commit` and slotinfo).
    const bs::Slot cmdline_slot = bs::BootRunningSlot();

    // The heartbeat must not block on the filesystem: every other periodic
    // health duty waits behind it. That is not hypothetical - on 2026-08-03 a
    // wedged FAT32 write stopped the heartbeat at t=18.2s and the
    // hung-task detector never ran again for the remaining 455 seconds,
    // so a task hung for 459 s produced zero warnings and CI saw only an
    // opaque qemu_timeout.
    //
    // Resolve the selected ESP and take ONLY its actual volume slot mutex
    // with a bound, retrying on the next beat if it is contended. Delaying
    // a boot-slot update is cheap; losing the heartbeat is not. The reads
    // under that lock can still wedge (USB mass storage has no timeout on
    // its session lock), which is why the hung-task detector has a task of
    // its own (HungTaskWatchMain).
    const ::duetos::fs::fat32::Volume* vol = nullptr;
    const auto esp_st = ::duetos::fs::fat32::Fat32TryAcquireEspVolume(::duetos::fs::fat32::kFat32BestEffortTicks, &vol);
    if (esp_st == ::duetos::fs::fat32::Fat32TryStatus::Busy)
    {
        LogWithValue(LogLevel::Warn, "kheartbeat", "boot-slot step: volume busy, retry next beat", confirm_healthy);
        return false;
    }
    const bool read_only_esp = (esp_st == ::duetos::fs::fat32::Fat32TryStatus::ReadOnly);
    if (vol == nullptr && !BootSlotNoVolumeHandled())
        return false;
    static constinit bool s_retry_pending = false;
    static constinit bs::State s_retry_state = {};
    static constinit u32 s_persist_failures = 0;
    bs::State st{};
    const upd::UpdateStatus rc =
        BootSlotTransition(vol, cmdline_slot, confirm_healthy, &s_retry_pending, &s_retry_state, &st);
    if (vol != nullptr)
    {
        ::duetos::fs::fat32::Fat32EndBestEffortForVolume(vol);
    }
    if (vol == nullptr)
    {
        // Dev boot: no volume carries the ESP /boot layout, so the record
        // lives in RAM only. Expected, so say it once at INFO. A selected
        // read-only ESP also lands here; BootSlotNoVolumeHandled already
        // WARNed for it, so stay quiet.
        static constinit bool s_no_layout_logged = false;
        if (!s_no_layout_logged && !read_only_esp)
        {
            s_no_layout_logged = true;
            Log(LogLevel::Info, "kheartbeat", "boot-slot: no ESP layout; slot state kept in RAM only");
        }
        return true;
    }
    if (rc == upd::UpdateStatus::PersistStateFailed)
    {
        // A real write failure. The next beat re-persists the same record
        // (BootSlotTransition), a bounded number of times; after giving up,
        // the next boot's attempt reconciles grub.cfg with the record.
        ++s_persist_failures;
        const bool retry = s_persist_failures < kBootSlotPersistAttempts;
        LogWithValue(LogLevel::Warn, "kheartbeat",
                     retry ? "boot-slot persist failed, retry next beat: attempt"
                           : "boot-slot persist failed, giving up: attempts",
                     s_persist_failures);
        if (retry)
            return false;
        s_persist_failures = 0;
        s_retry_pending = false;
        return true;
    }
    s_persist_failures = 0;
    if (rc == upd::UpdateStatus::RunningSlotUnknown)
    {
        // No trustworthy slot= (legacy entry, or a slot the record does not
        // expect): nothing was charged, confirmed or promoted.
        if (st.pending == bs::Slot::kA || st.pending == bs::Slot::kB)
            LogWithString(LogLevel::Warn, "kheartbeat",
                          "boot-slot: running slot unknown; pending slot left unconfirmed", "pending",
                          bs::Name(st.pending));
        return true;
    }
    if (confirm_healthy)
    {
        LogWithString(LogLevel::Info, "kheartbeat", "boot-slot healthy", "active", bs::Name(st.active));
    }
    else if (st.pending == bs::Slot::kA || st.pending == bs::Slot::kB)
    {
        LogWithValue(LogLevel::Info, "kheartbeat", "boot-slot attempt charged: tries_remaining", st.tries_remaining);
    }
    if (rc != upd::UpdateStatus::Ok)
    {
        LogWithString(LogLevel::Warn, "kheartbeat", "boot-slot step not persisted", "status",
                      upd::UpdateStatusName(rc));
    }
    else if (confirm_healthy)
    {
        LogWithString(LogLevel::Info, "kheartbeat", "boot-slot persisted", "path", bs::kSlotStateFilePath);
    }
    return true;
}

u64 DeltaClampMonotonic(const char* counter_name, u64 now, u64 prev)
{
    if (now >= prev)
        return now - prev;

    // Counter regression should never happen. Emit a structured
    // warning so post-mortem logs show which counter went bad and
    // by how much, then clamp to keep heartbeat math deterministic.
    LogWith2Values(LogLevel::Warn, "kheartbeat", "counter regressed", "now", now, "prev", prev);
    LogWithString(LogLevel::Warn, "kheartbeat", "counter regressed name", "counter", counter_name);
    return 0;
}

// ------- kstat readers for the heartbeat-observed counters. -------
//
// Each reader is a static function that pulls the live value from
// the existing source-of-truth accessor (`sched::SchedStatsRead`,
// `mm::KernelHeapStatsRead`, etc.). All accessors are documented as
// cheap snapshots — they're already called every heartbeat for the
// klog emissions below. The kstat registry exposes the same numbers
// to machine consumers (kshell, /proc/kstat, future FMA reader)
// without parsing the klog text stream.
//
// The klog emissions stay — kstat is a parallel structured surface,
// not a replacement. Human operators reading the serial log keep the
// one-line-per-counter view; tooling gets the typed value.

u64 ReadSchedContextSwitches(void*)
{
    return ::duetos::sched::SchedStatsRead().context_switches;
}
u64 ReadSchedTasksLive(void*)
{
    return ::duetos::sched::SchedStatsRead().tasks_live;
}
u64 ReadSchedTasksSleeping(void*)
{
    return ::duetos::sched::SchedStatsRead().tasks_sleeping;
}
u64 ReadSchedTasksBlocked(void*)
{
    return ::duetos::sched::SchedStatsRead().tasks_blocked;
}
u64 ReadSchedTasksCreated(void*)
{
    return ::duetos::sched::SchedStatsRead().tasks_created;
}
u64 ReadSchedTasksExited(void*)
{
    return ::duetos::sched::SchedStatsRead().tasks_exited;
}

u64 ReadHeapUsedBytes(void*)
{
    return ::duetos::mm::KernelHeapStatsRead().used_bytes;
}
u64 ReadHeapFreeBytes(void*)
{
    return ::duetos::mm::KernelHeapStatsRead().free_bytes;
}
u64 ReadHeapLargestFreeRun(void*)
{
    return ::duetos::mm::KernelHeapStatsRead().largest_free_run;
}
u64 ReadHeapAllocCount(void*)
{
    return ::duetos::mm::KernelHeapStatsRead().alloc_count;
}
u64 ReadHeapFreeCount(void*)
{
    return ::duetos::mm::KernelHeapStatsRead().free_count;
}

// KMalloc slab-route layer (<= 512 B allocations). Both gauges are a
// BREAKDOWN of heap_used_bytes — slabs are KMalloc-backed — so
// mm:heap_used_bytes keeps its meaning; these tell "live in routed
// objects" from "parked free in route caches" without parsing logs.
u64 ReadHeapRoutedLiveBytes(void*)
{
    return ::duetos::mm::KernelHeapStatsRead().routed_live_bytes;
}
u64 ReadHeapRoutedCachedBytes(void*)
{
    return ::duetos::mm::KernelHeapStatsRead().routed_cached_free_bytes;
}

u64 ReadFramesFree(void*)
{
    return ::duetos::mm::FreeFramesCount();
}

u64 ReadCpusOnline(void*)
{
    return ::duetos::arch::SmpCpusOnline();
}
u64 ReadCpuBusyPct(void*)
{
    const auto s = ::duetos::sched::SchedStatsRead();
    const u64 total = s.total_ticks;
    if (total == 0)
    {
        return 0;
    }
    return ((total - s.idle_ticks) * 100u) / total;
}

u64 ReadHealthIssuesTotal(void*)
{
    return ::duetos::core::RuntimeCheckerStatusRead().issues_found_total;
}

u64 ReadFmaSuspectCount(void*)
{
    return static_cast<u64>(::duetos::diag::fma::SuspectCount());
}

u64 ReadFmaEventsTotal(void*)
{
    return ::duetos::diag::fma::EreportStatsRead().events_total;
}

u64 ReadFmaEventsDropped(void*)
{
    return ::duetos::diag::fma::EreportStatsRead().events_dropped;
}

u64 ReadFmaDiagnosesTotal(void*)
{
    return ::duetos::diag::fma::EreportStatsRead().diagnoses_total;
}

// PMU -> profiler bridge (U20). The callstack profiler's default
// session (diag/profiler.h) is what the per-beat `[kheartbeat] perf`
// summary reports. The only live sampler, the NMI watchdog's PMU
// overflow, writes the separate perf_profile ring (PerfRecord: rip, cpu,
// pid and a bounded frame-pointer caller chain, NMI-safe, no lock); the
// profiler session takes a spinlock, so NMI context cannot feed it
// directly. Each beat moves the samples taken since the last beat across
// with their cpu / pid / [rip, callers...] frames. The buffer (256 x 80 B)
// and cursor are touched only by the heartbeat thread.
constinit u64 g_pmu_bridge_cursor = 0;
constinit ::duetos::diag::PerfSample g_pmu_bridge_buf[::duetos::diag::profiler::kProfilerMaxSamples] = {};

u32 BridgePmuSamplesToProfiler()
{
    namespace prof = ::duetos::diag::profiler;
    const u32 got =
        ::duetos::diag::PerfSnapshotSince(&g_pmu_bridge_cursor, g_pmu_bridge_buf, prof::kProfilerMaxSamples);
    return prof::ProfilerIngestPerfSamples(prof::ProfilerDefaultSession(), g_pmu_bridge_buf, got);
}

// Per-task wake-ups since the previous beat (heartbeat thread only).
constinit ::duetos::diag::wake_rate::Table g_wake_rate = {};

void ReportWakeRate()
{
    namespace wr = ::duetos::diag::wake_rate;
    wr::Begin(g_wake_rate);
    sched::SchedEnumerate([](const sched::SchedTaskInfo& info, void* cookie)
                          { wr::Feed(*static_cast<wr::Table*>(cookie), info.id, info.name, info.wakeups); },
                          &g_wake_rate);
    const u64 total = wr::End(g_wake_rate);
    char top[320]; // the rest of a 384-byte klog line is its prefix
    wr::FormatTop(g_wake_rate, top, sizeof(top));
    LogWithValue(LogLevel::Info, "kheartbeat", "task_wakes_delta", total);
    LogWithString(LogLevel::Info, "kheartbeat", "task_wakes_top", "wakes", top);
}

// One-shot registration of every heartbeat-observed counter into
// the kstat registry. Called from the first heartbeat beat — the
// scheduler / heap / frame-allocator surfaces all exist by then
// (the heartbeat itself can't have started without them). Latched
// so subsequent beats skip the work; if a registration fails
// (`g_register_failures` ticks), we log it once and proceed — the
// kstat registry is best-effort, never gating.
void RegisterHeartbeatKstats()
{
    using K = ::duetos::diag::KstatKind;
    namespace D = ::duetos::diag;

    // Snapshot the failure baseline BEFORE our batch so we only
    // attribute new failures to our calls. The boot-time
    // `KstatSelfTest` deliberately exercises the dup-key reject,
    // leaving `register_failures = 1`; without the baseline a
    // clean run would emit a misleading WARN here.
    const u32 pre_failures = D::KstatRegistryStatsRead().register_failures;

    D::KstatRegister("sched", "context_switches", K::Counter, &ReadSchedContextSwitches, nullptr);
    D::KstatRegister("sched", "tasks_live", K::Gauge, &ReadSchedTasksLive, nullptr);
    D::KstatRegister("sched", "tasks_sleeping", K::Gauge, &ReadSchedTasksSleeping, nullptr);
    D::KstatRegister("sched", "tasks_blocked", K::Gauge, &ReadSchedTasksBlocked, nullptr);
    D::KstatRegister("sched", "tasks_created", K::Counter, &ReadSchedTasksCreated, nullptr);
    D::KstatRegister("sched", "tasks_exited", K::Counter, &ReadSchedTasksExited, nullptr);

    D::KstatRegister("mm", "heap_used_bytes", K::Gauge, &ReadHeapUsedBytes, nullptr);
    D::KstatRegister("mm", "heap_free_bytes", K::Gauge, &ReadHeapFreeBytes, nullptr);
    D::KstatRegister("mm", "heap_largest_free_run", K::Gauge, &ReadHeapLargestFreeRun, nullptr);
    D::KstatRegister("mm", "heap_alloc_count", K::Counter, &ReadHeapAllocCount, nullptr);
    D::KstatRegister("mm", "heap_free_count", K::Counter, &ReadHeapFreeCount, nullptr);
    D::KstatRegister("mm", "kmalloc_routed_live_bytes", K::Gauge, &ReadHeapRoutedLiveBytes, nullptr);
    D::KstatRegister("mm", "kmalloc_routed_cached_bytes", K::Gauge, &ReadHeapRoutedCachedBytes, nullptr);
    D::KstatRegister("mm", "frames_free", K::Gauge, &ReadFramesFree, nullptr);

    D::KstatRegister("cpu", "online", K::Gauge, &ReadCpusOnline, nullptr);
    D::KstatRegister("cpu", "busy_pct", K::Gauge, &ReadCpuBusyPct, nullptr);

    D::KstatRegister("health", "issues_total", K::Counter, &ReadHealthIssuesTotal, nullptr);

    // FMA: per-spec the "health:suspects" gauge is the live count of
    // diagnosis-engine suspects. Sibling counters expose ereport
    // throughput for tooling that wants to plot the engine's load.
    D::KstatRegister("health", "suspects", K::Gauge, &ReadFmaSuspectCount, nullptr);
    D::KstatRegister("fma", "events_total", K::Counter, &ReadFmaEventsTotal, nullptr);
    D::KstatRegister("fma", "events_dropped", K::Counter, &ReadFmaEventsDropped, nullptr);
    D::KstatRegister("fma", "diagnoses_total", K::Counter, &ReadFmaDiagnosesTotal, nullptr);

    const auto stats = D::KstatRegistryStatsRead();
    LogWithValue(LogLevel::Info, "kheartbeat", "kstat entries live", stats.entries_live);
    if (stats.register_failures > pre_failures)
    {
        // Strictly OUR failures — the self-test's intentional
        // dup-key reject is excluded by the pre-batch baseline.
        LogWithValue(LogLevel::Warn, "kheartbeat", "kstat register failures", stats.register_failures - pre_failures);
    }
}

[[noreturn]] void HeartbeatMain(void* /*arg*/)
{
    // Previous-beat snapshots so we can emit deltas/rates in addition
    // to lifetime counters. This makes the heartbeat self-debuggable:
    // operators can spot "stuck" subsystems (no progress deltas) and
    // sudden spikes (e.g. scheduler churn) without doing manual
    // subtraction between two distant log lines.
    u64 prev_tick_sample = sched::SchedNowTicks();
    auto prev_sched_stats = sched::SchedStatsRead();
    auto prev_heap_stats = mm::KernelHeapStatsRead();

    // Absolute-deadline cadence. Incrementing the deadline each
    // iteration eliminates drift from the dump body's own latency —
    // otherwise a heartbeat that takes 12 ms to serialize every 5 s
    // pushes the period out by 0.2% per beat. SchedSleepUntil's
    // wrap-safe compare handles the "already past" case by
    // yielding, so a long stall just compresses subsequent
    // heartbeats rather than breaking the loop.
    u64 deadline = sched::SchedNowTicks() + kHeartbeatTicks;
    // A/B-slot accounting. BootSlotChargeEarly normally charged the boot
    // attempt already, right after storage mounted; this only finishes it
    // (volume was busy, or a persist failure is being retried by
    // re-persisting the charged record). Once we've made it past the FIRST
    // heartbeat delay the boot path is provably reaching steady state, and
    // the slot is confirmed healthy against the persisted record. The
    // health confirmation never runs before the attempt was charged.
    static constinit bool s_marked_healthy = false;
    if (!g_boot_attempt_charged)
        g_boot_attempt_charged = BootSlotStep(/*confirm_healthy=*/false);
    ::duetos::drivers::watchdog::WatchdogInit();
    ::duetos::drivers::watchdog::WatchdogTestHang();
    // Register all heartbeat-observed counters into the kstat
    // registry on the very first beat. One-shot via a static guard;
    // subsequent beats just walk the registry via `/proc/kstat`.
    // Deferring to the first beat (rather than registering at boot
    // self-test time) keeps the kstat registry empty during the
    // self-test, so the test can assert exact entry counts.
    static constinit bool s_kstat_registered = false;
    for (;;)
    {
        sched::SchedSleepUntil(deadline);
        deadline += kHeartbeatTicks;
        if (!s_kstat_registered)
        {
            RegisterHeartbeatKstats();
            s_kstat_registered = true;
        }
        if (!g_boot_attempt_charged)
        {
            g_boot_attempt_charged = BootSlotStep(/*confirm_healthy=*/false);
        }
        else if (!s_marked_healthy)
        {
            // Persist the confirmed record to /boot/duetos-slot.cfg so the
            // next bootloader pass sees a refilled tries_remaining, the
            // promoted pending slot and the up-to-date last_healthy.
            s_marked_healthy = BootSlotStep(/*confirm_healthy=*/true);
        }

        const auto sched_stats = sched::SchedStatsRead();
        const auto heap_stats = mm::KernelHeapStatsRead();
        const u64 beat_ticks = DeltaClampMonotonic("total_ticks", sched_stats.total_ticks, prev_tick_sample);
        const u64 ctx_switches_delta =
            DeltaClampMonotonic("context_switches", sched_stats.context_switches, prev_sched_stats.context_switches);
        const u64 tasks_created_delta =
            DeltaClampMonotonic("tasks_created", sched_stats.tasks_created, prev_sched_stats.tasks_created);
        const u64 tasks_exited_delta =
            DeltaClampMonotonic("tasks_exited", sched_stats.tasks_exited, prev_sched_stats.tasks_exited);
        const u64 heap_allocs_delta =
            DeltaClampMonotonic("heap_alloc_count", heap_stats.alloc_count, prev_heap_stats.alloc_count);
        const u64 heap_frees_delta =
            DeltaClampMonotonic("heap_free_count", heap_stats.free_count, prev_heap_stats.free_count);
        const u64 ctx_switches_per_sec = (beat_ticks > 0) ? (ctx_switches_delta * kTimerHz) / beat_ticks : 0;

        // One compound line per stat category. Keeping each line short
        // enough that grep extracts one field cleanly, and keeping the
        // category on the left so log reading is predictable.
        LogWithValue(LogLevel::Info, "kheartbeat", "cpus_online", arch::SmpCpusOnline());
        LogWithValue(LogLevel::Info, "kheartbeat", "ctx_switches", sched_stats.context_switches);
        LogWithValue(LogLevel::Info, "kheartbeat", "ctx_switches_delta", ctx_switches_delta);
        LogWithValue(LogLevel::Info, "kheartbeat", "ctx_switches_per_sec", ctx_switches_per_sec);
        LogWithValue(LogLevel::Info, "kheartbeat", "tasks_live", sched_stats.tasks_live);
        LogWithValue(LogLevel::Info, "kheartbeat", "tasks_sleeping", sched_stats.tasks_sleeping);
        LogWithValue(LogLevel::Info, "kheartbeat", "tasks_blocked", sched_stats.tasks_blocked);
        LogWithValue(LogLevel::Info, "kheartbeat", "tasks_reaped", sched_stats.tasks_reaped);
        LogWithValue(LogLevel::Info, "kheartbeat", "tasks_created_delta", tasks_created_delta);
        LogWithValue(LogLevel::Info, "kheartbeat", "tasks_exited_delta", tasks_exited_delta);
        LogWithValue(LogLevel::Info, "kheartbeat", "heap_used_bytes", heap_stats.used_bytes);
        LogWithValue(LogLevel::Info, "kheartbeat", "heap_free_bytes", heap_stats.free_bytes);
        LogWithValue(LogLevel::Info, "kheartbeat", "heap_largest_free_run", heap_stats.largest_free_run);
        LogWithValue(LogLevel::Info, "kheartbeat", "heap_free_chunks", heap_stats.free_chunk_count);
        LogWithValue(LogLevel::Info, "kheartbeat", "heap_allocs_delta", heap_allocs_delta);
        LogWithValue(LogLevel::Info, "kheartbeat", "heap_frees_delta", heap_frees_delta);
        LogWithValue(LogLevel::Info, "kheartbeat", "frames_free", mm::FreeFramesCount());
        LogWithValue(LogLevel::Info, "kheartbeat", "heartbeat_beat_ticks", beat_ticks);
        ReportWakeRate();
        // Translator overhead snapshot. Match the Info-level kheartbeat
        // telemetry above: emit only when the runtime log threshold allows
        // Info (debug builds or explicit `loglevel i`/`d`), preventing
        // unconditional raw-serial zero-count spam every 5 s on release boots.
        if (GetLogThreshold() <= LogLevel::Info)
        {
            ::duetos::subsystems::translation::TranslatorOverheadDump();
        }
        // System CPU-busy fraction, since boot. total_ticks is the
        // raw 100 Hz timer count; idle_ticks is the subset spent in
        // the idle task (priority == Idle). 100 - idle/total = busy%.
        // Guard against 0 ticks when the heartbeat beats before the
        // first real timer tick arrives.
        const u64 total = sched_stats.total_ticks;
        const u64 busy_pct = (total > 0) ? ((total - sched_stats.idle_ticks) * 100u / total) : 0;
        LogWithValue(LogLevel::Info, "kheartbeat", "cpu_busy_pct", busy_pct);

        // Runtime invariant scan. Each failing test emits its
        // own Warn-level klog line via `Report`; we also surface
        // the per-scan count + cumulative total here so the
        // heartbeat line is self-contained for machine parsing.
        RuntimeCheckerTick();
        const auto& h = RuntimeCheckerStatusRead();
        LogWithValue(LogLevel::Info, "kheartbeat", "health_last_scan_issues", h.last_scan_issues);
        LogWithValue(LogLevel::Info, "kheartbeat", "health_issues_total", h.issues_found_total);

        // Drain any deferred fault-react reports recorded from
        // the trap handler since the previous beat. Each pending
        // slot is dispatched through diag::FaultReactDispatch so
        // the per-domain policy + kernel-owned floor get a say
        // before the lossless restart bool fires. Must run BEFORE
        // FaultDomainTick so a `RestartDomain` reaction's
        // re-MarkRestart is picked up by the same beat.
        ::duetos::diag::FaultReactDrainPending();

        // Drain any fault-domain restart requests posted from the
        // trap handler since the previous beat. Cheap when no
        // flags are set — one linear scan over the bounded
        // registry.
        FaultDomainTick();
        LogWithValue(LogLevel::Info, "kheartbeat", "fault_domains_count", FaultDomainCount());

        // Drain IOMMU DMA faults (VT-d fault records the IRQ left plus the
        // AMD-Vi event log, which has no interrupt yet) into the fault ring
        // and report them per device. Silent when clean; no-op without an
        // IOMMU.
        (void)::duetos::drivers::iommu::IommuFaultPoll();

        // PCIe link errors: read, clear and count each function's AER status,
        // one log line per burst. Silent when clean.
        ::duetos::drivers::pci::PciAerPoll();

        // Sweep the storage controllers for surprise-removal: a SATA
        // drive or NVMe controller unplugged while idle never raises an
        // I/O error (nothing is issuing commands), so without this poll
        // the kernel would keep believing a yanked-but-idle disk is
        // alive until the next read. Each call latches a vanished
        // device offline so subsequent I/O fails fast. Silent when
        // every device is healthy; no-op when none are present. Same
        // "poll from the heartbeat until a hot-unplug IRQ lands" pattern
        // as the VT-d fault poll above.
        ::duetos::drivers::storage::AhciHealthPoll();
        ::duetos::drivers::storage::NvmeHealthPoll();
        ::duetos::drivers::storage::AhciHotplugPoll();
        ::duetos::drivers::storage::NvmeHotplugPoll();
        ::duetos::drivers::usb::xhci::XhciHotplugPoll();
        // Baseline and arm boot-sector write-guard rules immediately for any
        // newly hot-attached / reattached whole disks instead of leaving them
        // unguarded until the next 5s RuntimeCheckerTick. Non-blocking try-lock
        // avoids stalling kheartbeat behind an open installer window.
        RuntimeCheckerTryCaptureMissingDiskBaselines();

        // FMA diagnosis pass. Runs AFTER FaultReactDrainPending +
        // FaultDomainTick so the engine sees the full picture of
        // this beat's events. v0: 3 rules (ECC / driver / kernel-
        // integrity correlation). Cheap when the ereport ring is
        // empty (one walk over 256 slots + filter); sub-ms even at
        // a full ring. The returned new-suspect count is logged
        // only when non-zero so a clean boot stays quiet.
        const u32 new_suspects = ::duetos::diag::fma::DiagnoseTick();
        if (new_suspects > 0)
        {
            LogWithValue(LogLevel::Warn, "kheartbeat", "fma_new_suspects", new_suspects);
        }

        // Refresh /proc/dumps with the current recent-dumps ring
        // so userland tools see the latest crash records without
        // a shell session. Cheap when the ring is empty (one
        // bounded scan + zero copy).
        ::duetos::fs::RamfsDumpsSnapshot();

        // Refresh /proc/fixjournal from the live fix-journal ring.
        // Same shape: bounded format, no allocations, refreshed on
        // every heartbeat so the ramfs view is at most one tick
        // stale. Reviewers (Claude or human) read this directly
        // without needing a shell prompt; the userland flusher
        // (slice 5) also pulls from here.
        ::duetos::fs::RamfsFixJournalSnapshot();

        // Refresh /proc/kstat from the live kstat registry. Same
        // bounded-format pattern: one walk over <=128 entries, each
        // entry's reader is documented as cheap, no allocations.
        // Userland tooling reads /proc/kstat for typed metrics in
        // parallel with the human-readable klog emissions below.
        ::duetos::fs::RamfsKstatSnapshot();
        // Feed the profiler session the PMU samples taken since the
        // last beat; the summary below is silent while it stays empty
        // (no perfmon, e.g. QEMU TCG).
        (void)BridgePmuSamplesToProfiler();
        if (::duetos::diag::profiler::ProfilerTotalSamples(::duetos::diag::profiler::ProfilerDefaultSession()) > 0ULL)
        {
            ::duetos::diag::profiler::PerfEmitHeartbeatSummary(::duetos::diag::profiler::ProfilerDefaultSession());
        }

        prev_tick_sample = sched_stats.total_ticks;
        prev_sched_stats = sched_stats;
        prev_heap_stats = heap_stats;
    }
}

// The hung-task detector on its own task. Nothing here touches storage: the
// heartbeat does (boot-slot record, boot-sector health scan), and a read
// that never returns must not silence the detector that reports it. For the
// same reason the chipset watchdog (watchdog=1) is reloaded here: one wedged
// USB stick is no cause to reset a machine that still schedules.
[[noreturn]] void HungTaskWatchMain(void* /*arg*/)
{
    for (;;)
    {
        sched::SchedSleepTicks(kHeartbeatTicks);
        ::duetos::diag::HungTaskTick();
        ::duetos::drivers::watchdog::WatchdogPet();
    }
}

} // namespace

void BootSlotChargeEarly()
{
    g_boot_attempt_charged = BootSlotStep(/*confirm_healthy=*/false);
    if (CmdlineMatches(FindBootCmdline(0), "bootslot_crash", "after_charge"))
        Panic("kheartbeat", "bootslot_crash=after_charge: forced crash after the early boot-attempt charge");
}

void BootSlotCrashHookBeforeStorage()
{
    if (CmdlineMatches(FindBootCmdline(0), "bootslot_crash", "before_storage"))
        Panic("kheartbeat", "bootslot_crash=before_storage: forced crash before storage mounts");
}

void StartHeartbeatThread()
{
    static constinit bool s_started = false;
    KASSERT(!s_started, "core/heartbeat", "double StartHeartbeatThread");
    s_started = true;

    sched::SchedCreate(&HeartbeatMain, nullptr, "kheartbeat");
    sched::SchedCreate(&HungTaskWatchMain, nullptr, "khungtask");
}

} // namespace duetos::core
