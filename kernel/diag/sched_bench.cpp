#include "diag/sched_bench.h"

#include "acpi/acpi.h"
#include "arch/x86_64/smp.h"
#include "cpu/percpu.h"
#include "sched/sched.h"
#include "time/timekeeper.h"

namespace duetos::core::diag
{

namespace
{

constexpr u32 kTicksPerSec = 100;
constexpr u32 kHogCount = 4;
constexpr u32 kWakeSamples = 200;
constexpr u32 kSettleWindowsMax = 120;
constexpr u64 kIdleSettledPct = 90;

// One line of `key=value` output, built in place and emitted whole so lines
// from other CPUs cannot land inside it.
class Line
{
  public:
    explicit Line(const char* head) { Text(head); }

    Line& Text(const char* s)
    {
        while (*s != '\0' && m_len + 2 < sizeof(m_buf))
        {
            m_buf[m_len++] = *s++;
        }
        return *this;
    }

    Line& Num(u64 v)
    {
        char rev[20];
        u32 n = 0;
        do
        {
            rev[n++] = static_cast<char>('0' + v % 10);
            v /= 10;
        } while (v != 0);
        while (n > 0 && m_len + 2 < sizeof(m_buf))
        {
            m_buf[m_len++] = rev[--n];
        }
        return *this;
    }

    void Emit(SchedBenchLineFn emit)
    {
        m_buf[m_len] = '\n';
        m_buf[m_len + 1] = '\0';
        emit(m_buf);
    }

  private:
    char m_buf[320];
    u32 m_len = 0;
};

struct CpuSample
{
    bool valid;
    u64 total;
    u64 idle;
    cpu::SchedCpuCounters counters;
};

struct Sample
{
    CpuSample cpus[acpi::kMaxCpus];
};

void TakeSample(Sample* s)
{
    for (u32 id = 0; id < acpi::kMaxCpus; ++id)
    {
        CpuSample& c = s->cpus[id];
        c = CpuSample{};
        c.valid = sched::SchedStatsReadCpu(id, &c.total, &c.idle) && sched::SchedCpuCountersRead(id, &c.counters);
    }
}

// Percentage of `total` ticks not spent idle. A one-tick-stale idle count can
// exceed the total by one, hence the clamp.
u64 BusyPct(u64 total, u64 idle)
{
    return (total == 0 || idle >= total) ? 0 : ((total - idle) * 100) / total;
}

// Benchmark state shared with the worker tasks. Static, because a worker may
// still be reading it while the driver gives up on a timeout; g_running stays
// set until every worker has left.
struct Shared
{
    sched::WaitQueue wq;
    u64 wake_seq;
    u64 wake_ns;
    u32 parked;
    u32 woken;
    u32 hog_cpu;
    u32 stop;
    u32 live;
    u64 latency_ns[kWakeSamples];
    u64 work[kHogCount];
};
constinit Shared g_shared = {};
constinit Sample g_before = {};
constinit Sample g_after = {};
constinit bool g_running = false;

void WorkerExit()
{
    __atomic_fetch_sub(&g_shared.live, 1u, __ATOMIC_RELEASE);
    sched::SchedExit();
}

bool WaitWorkersGone(u32 max_ticks)
{
    for (u32 i = 0; i < max_ticks; ++i)
    {
        if (__atomic_load_n(&g_shared.live, __ATOMIC_ACQUIRE) == 0)
        {
            return true;
        }
        sched::SchedSleepTicks(1);
    }
    return __atomic_load_n(&g_shared.live, __ATOMIC_ACQUIRE) == 0;
}

// Fixed-size unit of integer work; the volatile keeps the loop in the binary.
void SpinUnit()
{
    volatile u32 x = 1;
    for (u32 i = 0; i < 2000; ++i)
    {
        x = x * 3u + 1u;
    }
}

void HogEntry(void* arg)
{
    u64* work = static_cast<u64*>(arg);
    while (__atomic_load_n(&g_shared.stop, __ATOMIC_RELAXED) == 0)
    {
        SpinUnit();
        __atomic_store_n(work, *work + 1, __ATOMIC_RELAXED);
    }
    WorkerExit();
}

// Sleeps with `last_cpu` pointing at the busy waker's CPU, then records how
// long after the wake it got to run.
void WakeeEntry(void*)
{
    sched::Task* self = sched::CurrentTask();
    for (u32 i = 0; i < kWakeSamples; ++i)
    {
        // Come back to the waker's CPU, then drop the pin so the wake is free
        // to choose any CPU.
        (void)sched::SchedSetAffinity(self, g_shared.hog_cpu);
        sched::SchedSleepTicks(1);
        (void)sched::SchedSetAffinityMask(self, ~0u);

        const u64 seen = __atomic_load_n(&g_shared.wake_seq, __ATOMIC_ACQUIRE);
        __atomic_store_n(&g_shared.parked, i + 1, __ATOMIC_RELEASE);
        (void)sched::WaitQueueBlockIfSequenceUnchanged(&g_shared.wq, &g_shared.wake_seq, seen);
        // The monotonic clock, not the TSC: TscToNanos answers 0 on a CPU
        // without an invariant TSC, which includes the usual QEMU guest.
        const u64 now = time::MonotonicNs();
        const u64 then = __atomic_load_n(&g_shared.wake_ns, __ATOMIC_ACQUIRE);
        g_shared.latency_ns[i] = (now > then) ? now - then : 0;
        __atomic_store_n(&g_shared.woken, i + 1, __ATOMIC_RELEASE);
    }
    WorkerExit();
}

// Pinned, never sleeps: every wake it does comes from a CPU that stays busy.
void WakerEntry(void*)
{
    for (u32 i = 0; i < kWakeSamples; ++i)
    {
        while (__atomic_load_n(&g_shared.parked, __ATOMIC_ACQUIRE) != i + 1)
        {
            asm volatile("pause");
        }
        for (u32 k = 0; k < 50; ++k)
        {
            SpinUnit();
        }
        __atomic_store_n(&g_shared.wake_ns, time::MonotonicNs(), __ATOMIC_RELEASE);
        __atomic_fetch_add(&g_shared.wake_seq, 1u, __ATOMIC_ACQ_REL);
        (void)sched::WaitQueueWakeOne(&g_shared.wq);
        while (__atomic_load_n(&g_shared.woken, __ATOMIC_ACQUIRE) != i + 1)
        {
            asm volatile("pause");
        }
    }
    WorkerExit();
}

void PrepareOnHogCpu(sched::Task* task, void*)
{
    (void)sched::SchedSetAffinity(task, g_shared.hog_cpu);
}

bool Spawn(sched::TaskEntry entry, void* arg, const char* name, bool pin)
{
    __atomic_fetch_add(&g_shared.live, 1u, __ATOMIC_RELAXED);
    const sched::TaskCreateResult r = pin ? sched::SchedCreatePrepared(entry, arg, name, &PrepareOnHogCpu, nullptr)
                                          : sched::SchedCreate(entry, arg, name);
    if (!r.created)
    {
        __atomic_fetch_sub(&g_shared.live, 1u, __ATOMIC_RELAXED);
    }
    return r.created;
}

// Wait until the rest of the boot has gone quiet, so the idle window measures
// the idle machine and not a service still starting.
u32 WaitForIdle()
{
    for (u32 w = 0; w < kSettleWindowsMax; ++w)
    {
        TakeSample(&g_before);
        sched::SchedSleepTicks(kTicksPerSec);
        TakeSample(&g_after);
        u64 total = 0;
        u64 idle = 0;
        for (u32 id = 0; id < acpi::kMaxCpus; ++id)
        {
            total += g_after.cpus[id].total - g_before.cpus[id].total;
            idle += g_after.cpus[id].idle - g_before.cpus[id].idle;
        }
        if (100 - BusyPct(total, idle) >= kIdleSettledPct)
        {
            return w + 1;
        }
    }
    return kSettleWindowsMax;
}

void ReportIdle(u32 secs, u32 settle, SchedBenchLineFn emit)
{
    TakeSample(&g_before);
    sched::SchedSleepTicks(static_cast<u64>(secs) * kTicksPerSec);
    TakeSample(&g_after);
    cpu::SchedCpuCounters d = {};
    u32 cpus = 0;
    for (u32 id = 0; id < acpi::kMaxCpus; ++id)
    {
        if (!g_before.cpus[id].valid || !g_after.cpus[id].valid)
        {
            continue;
        }
        ++cpus;
        const cpu::SchedCpuCounters& a = g_before.cpus[id].counters;
        const cpu::SchedCpuCounters& b = g_after.cpus[id].counters;
        d.entries += b.entries - a.entries;
        d.tick_entries += b.tick_entries - a.tick_entries;
        d.switches += b.switches - a.switches;
        d.fpu_saves += b.fpu_saves - a.fpu_saves;
        d.fpu_restores += b.fpu_restores - a.fpu_restores;
    }
    Line("[sched-bench] idle cpus=")
        .Num(cpus)
        .Text(" secs=")
        .Num(secs)
        .Text(" settle_s=")
        .Num(settle)
        .Text(" switches_per_s=")
        .Num(d.switches / secs)
        .Text(" passes_per_s=")
        .Num(d.entries / secs)
        .Text(" tick_passes_per_s=")
        .Num(d.tick_entries / secs)
        .Text(" fpu_saves_per_s=")
        .Num(d.fpu_saves / secs)
        .Text(" fpu_restores_per_s=")
        .Num(d.fpu_restores / secs)
        .Emit(emit);
}

bool ReportWake(SchedBenchLineFn emit)
{
    const u32 limit = arch::SmpCpuIdLimit();
    g_shared.hog_cpu = (limit > 1) ? 1u : 0u;
    if (!Spawn(&WakeeEntry, nullptr, "bench-wakee", /*pin=*/true))
    {
        return false;
    }
    if (!Spawn(&WakerEntry, nullptr, "bench-waker", /*pin=*/true))
    {
        // Release the wakee: every remaining block returns at once when the
        // sequence it saw has moved on.
        while (!WaitWorkersGone(1))
        {
            __atomic_fetch_add(&g_shared.wake_seq, 1u, __ATOMIC_ACQ_REL);
            (void)sched::WaitQueueWakeOne(&g_shared.wq);
        }
        return false;
    }
    while (!WaitWorkersGone(kTicksPerSec))
    {
    }

    // Insertion sort: 200 samples, off any hot path.
    u64* v = g_shared.latency_ns;
    for (u32 i = 1; i < kWakeSamples; ++i)
    {
        const u64 x = v[i];
        u32 j = i;
        for (; j > 0 && v[j - 1] > x; --j)
        {
            v[j] = v[j - 1];
        }
        v[j] = x;
    }
    if (v[kWakeSamples - 1] == 0)
    {
        // Not one wake took measurable time: the clock is at fault.
        Line("[sched-bench] wake unmeasured (no usable clock)").Emit(emit);
        return true;
    }
    Line("[sched-bench] wake samples=")
        .Num(kWakeSamples)
        .Text(" p50_us=")
        .Num(v[kWakeSamples / 2] / 1000)
        .Text(" p99_us=")
        .Num(v[(kWakeSamples * 99) / 100] / 1000)
        .Text(" max_us=")
        .Num(v[kWakeSamples - 1] / 1000)
        .Emit(emit);
    return true;
}

bool ReportLoad(u32 hogs, u32 secs, SchedBenchLineFn emit)
{
    __atomic_store_n(&g_shared.stop, 0u, __ATOMIC_RELAXED);
    bool ok = true;
    for (u32 i = 0; i < hogs; ++i)
    {
        g_shared.work[i] = 0;
        ok = Spawn(&HogEntry, &g_shared.work[i], "bench-hog", /*pin=*/false) && ok;
    }
    // Let placement settle before the window opens.
    sched::SchedSleepTicks(kTicksPerSec / 2);
    u64 work0 = 0;
    for (u32 i = 0; i < hogs; ++i)
    {
        work0 += __atomic_load_n(&g_shared.work[i], __ATOMIC_RELAXED);
    }
    TakeSample(&g_before);
    sched::SchedSleepTicks(static_cast<u64>(secs) * kTicksPerSec);
    TakeSample(&g_after);
    u64 work1 = 0;
    for (u32 i = 0; i < hogs; ++i)
    {
        work1 += __atomic_load_n(&g_shared.work[i], __ATOMIC_RELAXED);
    }
    __atomic_store_n(&g_shared.stop, 1u, __ATOMIC_RELAXED);
    while (!WaitWorkersGone(kTicksPerSec))
    {
    }

    Line line("[sched-bench] load hogs=");
    line.Num(hogs).Text(" secs=").Num(secs).Text(" busy_pct=");
    u64 switches = 0;
    u64 pulls = 0;
    bool first = true;
    for (u32 id = 0; id < acpi::kMaxCpus; ++id)
    {
        const CpuSample& a = g_before.cpus[id];
        const CpuSample& b = g_after.cpus[id];
        if (!a.valid || !b.valid)
        {
            continue;
        }
        line.Text(first ? "" : ",").Num(BusyPct(b.total - a.total, b.idle - a.idle));
        first = false;
        switches += b.counters.switches - a.counters.switches;
        pulls += b.counters.balance_pulls - a.counters.balance_pulls;
    }
    line.Text(" work_per_s=")
        .Num((work1 - work0) / secs)
        .Text(" switches_per_s=")
        .Num(switches / secs)
        .Text(" balance_pulls=")
        .Num(pulls)
        .Emit(emit);
    return ok;
}

} // namespace

bool SchedBenchRun(u32 secs, SchedBenchLineFn emit)
{
    if (emit == nullptr || __atomic_exchange_n(&g_running, true, __ATOMIC_ACQ_REL))
    {
        return false;
    }
    if (secs == 0)
    {
        secs = 1;
    }
    g_shared.wake_seq = 0;
    g_shared.parked = 0;
    g_shared.woken = 0;

    const u32 settle = WaitForIdle();
    ReportIdle(secs, settle, emit);
    bool ok = ReportWake(emit);
    ok = ReportLoad(1, secs, emit) && ok;
    ok = ReportLoad(kHogCount, secs, emit) && ok;
    Line(ok ? "[sched-bench] done" : "[sched-bench] INCOMPLETE (a worker task could not be created)").Emit(emit);

    __atomic_store_n(&g_running, false, __ATOMIC_RELEASE);
    return ok;
}

} // namespace duetos::core::diag
