/*
 * DuetOS - scheduler self-tests that need several running CPUs.
 *
 * The decision-function tests in sched.cpp feed synthetic queue lengths to one
 * function at a time. The tests here start real tasks on real CPUs and check
 * what the scheduler then does, which is the only way to notice a step that
 * exists but is never reached on some CPU.
 *
 * Context: boot task, Phase::Userland (every AP online). Each test starts
 * pinned CPU-bound tasks, waits a bounded number of ticks, stops them and waits
 * until they are gone. A verdict is one `[<name>] PASS` / `FAIL` / `SKIP` line;
 * nothing here panics.
 */

#include "acpi/acpi.h"
#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/smp.h"
#include "cpu/percpu.h"
#include "diag/soft_lockup.h"
#include "sched/sched.h"
#include "time/timekeeper.h"

namespace duetos::sched
{

namespace
{

constexpr u32 kNoCpu = ~0u;

struct SmpTestState
{
    u32 stop; // workers leave when set
    u32 live; // workers that have not left yet
};
constinit SmpTestState g_smp_test = {};

void SpinUntilStopped(void*)
{
    while (__atomic_load_n(&g_smp_test.stop, __ATOMIC_ACQUIRE) == 0)
    {
        asm volatile("pause");
    }
    __atomic_fetch_sub(&g_smp_test.live, 1u, __ATOMIC_RELEASE);
    SchedExit();
}

void PinTo(Task* task, void* cpu_id)
{
    (void)SchedSetAffinity(task, *static_cast<const u32*>(cpu_id));
}

// Start one worker pinned to `cpu_id` from its first instruction. Returns its
// tid, 0 on failure.
u64 StartPinned(TaskEntry entry, const char* name, u32 cpu_id)
{
    __atomic_fetch_add(&g_smp_test.live, 1u, __ATOMIC_RELAXED);
    const TaskCreateResult r = SchedCreatePrepared(entry, nullptr, name, &PinTo, &cpu_id);
    if (!r.created)
    {
        __atomic_fetch_sub(&g_smp_test.live, 1u, __ATOMIC_RELAXED);
        return 0;
    }
    return r.tid;
}

void StopWorkers()
{
    __atomic_store_n(&g_smp_test.stop, 1u, __ATOMIC_RELEASE);
    while (__atomic_load_n(&g_smp_test.live, __ATOMIC_ACQUIRE) != 0)
    {
        SchedSleepTicks(1);
    }
    __atomic_store_n(&g_smp_test.stop, 0u, __ATOMIC_RELEASE);
}

bool CpuOnline(u32 cpu_id)
{
    const cpu::PerCpu* p = (cpu_id < arch::SmpCpuIdLimit()) ? arch::SmpGetPercpu(cpu_id) : nullptr;
    return p != nullptr && p->online;
}

// Highest online CPU id below `below`, kNoCpu if there is none.
u32 OnlineCpuBelow(u32 below)
{
    for (u32 id = below; id > 0; --id)
    {
        if (CpuOnline(id - 1))
        {
            return id - 1;
        }
    }
    return kNoCpu;
}

cpu::SchedCpuCounters CountersOf(u32 cpu_id)
{
    cpu::SchedCpuCounters c = {};
    (void)SchedCpuCountersRead(cpu_id, &c);
    return c;
}

// Print `label` followed by a decimal value, for the FAIL lines.
void WriteField(const char* label, u64 value)
{
    arch::SerialWrite(label);
    char buf[21];
    u32 i = sizeof(buf) - 1;
    buf[i] = '\0';
    do
    {
        buf[--i] = static_cast<char>('0' + value % 10);
        value /= 10;
    } while (value != 0);
    arch::SerialWrite(&buf[i]);
}

} // namespace

void SchedApBalanceSelfTest()
{
    const u32 light = OnlineCpuBelow(arch::SmpCpuIdLimit());
    const u32 heavy = (light == kNoCpu) ? kNoCpu : OnlineCpuBelow(light);
    if (heavy == kNoCpu || light == 0)
    {
        arch::SerialWrite("[sched-apbalance-selftest] SKIP (needs an online AP)\n");
        return;
    }

    // 1. The periodic pass runs on every online CPU. 40 ticks is five periods.
    u64 passes_before[acpi::kMaxCpus] = {};
    for (u32 id = 0; id < acpi::kMaxCpus; ++id)
    {
        passes_before[id] = CountersOf(id).balance_passes;
    }
    SchedSleepTicks(40);
    u32 cpus_without_pass = 0;
    for (u32 id = 0; id < acpi::kMaxCpus; ++id)
    {
        if (CpuOnline(id) && CountersOf(id).balance_passes == passes_before[id])
        {
            ++cpus_without_pass;
        }
    }

    // 2. A pull lands on an AP. `light` and `heavy` each run a pinned hog, so
    // neither goes idle and steals; six more hogs wait on `heavy`. This task
    // stays on `heavy` and keeps interrupts off there from the moment the six
    // may run on `light` until one was pulled. Otherwise `heavy` can preempt
    // some of them first, the wake path places those on `light`, and the two
    // CPUs are too even for the forced pass to have anything to do.
    constexpr u32 kBacklog = 6;
    constexpr u32 kRounds = 5;
    constexpr u64 kPullWindowNs = 30'000'000; // three ticks
    Task* me = CurrentTask();
    const u32 my_mask = SchedGetAffinityMask(me);
    (void)SchedSetAffinity(me, heavy);
    u64 backlog[kBacklog] = {};
    bool started = StartPinned(&SpinUntilStopped, "baltest-light", light) != 0;
    started = StartPinned(&SpinUntilStopped, "baltest-heavy", heavy) != 0 && started;
    for (u64& tid : backlog)
    {
        tid = StartPinned(&SpinUntilStopped, "baltest-queue", heavy);
        started = started && tid != 0;
    }
    u64 pulls = 0;
    u32 pending = 0;
    for (u32 round = 0; started && round < kRounds && pulls == 0; ++round)
    {
        for (const u64 tid : backlog)
        {
            (void)SchedSetAffinityMaskByTid(tid, 1u << heavy);
        }
        SchedSleepTicks(10); // whatever sat on `light` goes back to `heavy`

        arch::Cli();
        const u64 before = CountersOf(light).balance_pulls;
        for (const u64 tid : backlog)
        {
            (void)SchedSetAffinityMaskByTid(tid, (1u << heavy) | (1u << light));
        }
        SchedRequestActiveBalance();
        const u64 start_ns = time::MonotonicNs();
        while (pulls == 0 && time::MonotonicNs() - start_ns < kPullWindowNs)
        {
            asm volatile("pause");
            pulls = CountersOf(light).balance_pulls - before;
        }
        arch::Sti();

        // A tick or two is enough; the rest is slack for a stalled vCPU.
        for (u32 t = 0; t < 20; ++t)
        {
            SchedSleepTicks(1);
            pending = SchedActiveBalancePending();
            if (pending == 0)
            {
                break;
            }
        }
    }
    (void)SchedSetAffinityMask(me, my_mask);
    StopWorkers();

    if (!started)
    {
        arch::SerialWrite("[sched-apbalance-selftest] SKIP (could not start workers)\n");
        return;
    }
    if (cpus_without_pass == 0 && pending == 0 && pulls != 0)
    {
        arch::SerialWrite("[sched-apbalance-selftest] PASS (every CPU balances, forced pass consumed, AP pulled)\n");
        return;
    }
    arch::SerialLineGuard line;
    arch::SerialWrite("[sched-apbalance-selftest] FAIL");
    WriteField(" cpus_without_pass=", cpus_without_pass);
    WriteField(" forced_mask_left=", pending);
    WriteField(" ap_pulls=", pulls);
    arch::SerialWrite("\n");
}

namespace
{

// A wake counts only if a CPU was idle for it, so go on until enough did.
constexpr u32 kWakeRoundsMax = 60;
constexpr u32 kWakesJudgedWanted = 20;
constexpr u32 kWakesJudgedMin = 5;

// Hand-shake between the pinned waker and the task it wakes.
struct WakeIdleState
{
    WaitQueue wq;
    u64 seq;
    u64 wakee_tid;
    u32 waker_cpu;
    u32 last;     // set by the waker before the wake that ends the test
    u32 rounds;   // wakes sent
    u32 parked;   // rounds the wakee has announced it is about to block
    u32 resumed;  // rounds the wakee has come back from
    u32 judged;   // rounds in which the waker has read where the wakee went
    u32 choice;   // wakes that found an idle CPU to go to
    u32 taken;    // of those, the ones placed off the waker's CPU
    u32 raced;    // wakes not judged: the idle CPU got other work first
    u32 unmarked; // wakes that found an idle CPU placement did not know about
};
constinit WakeIdleState g_wake_idle = {};

void WakeIdleWakee(void*)
{
    Task* self = CurrentTask();
    bool last = false;
    for (u32 round = 1; !last; ++round)
    {
        // Come home to the waker's CPU, then drop the pin: the wake below is
        // free to choose, and its hint names a CPU that is busy.
        (void)SchedSetAffinity(self, g_wake_idle.waker_cpu);
        SchedSleepTicks(1);
        (void)SchedSetAffinityMask(self, ~0u);
        const u64 seen = __atomic_load_n(&g_wake_idle.seq, __ATOMIC_ACQUIRE);
        __atomic_store_n(&g_wake_idle.parked, round, __ATOMIC_RELEASE);
        (void)WaitQueueBlockIfSequenceUnchanged(&g_wake_idle.wq, &g_wake_idle.seq, seen);
        last = __atomic_load_n(&g_wake_idle.last, __ATOMIC_ACQUIRE) != 0;
        // Going home rewrites the CPU the waker is about to read.
        while (__atomic_load_n(&g_wake_idle.judged, __ATOMIC_ACQUIRE) < round)
        {
            asm volatile("pause");
        }
        __atomic_store_n(&g_wake_idle.resumed, round, __ATOMIC_RELEASE);
    }
    __atomic_fetch_sub(&g_smp_test.live, 1u, __ATOMIC_RELEASE);
    SchedExit();
}

constexpr u32 kCpuBits = 32; // of the masks SchedIdleCpuSnapshot fills

u64 SwitchesOn(u32 cpu_id)
{
    const cpu::PerCpu* p = (cpu_id < arch::SmpCpuIdLimit()) ? arch::SmpGetPercpu(cpu_id) : nullptr;
    return (p == nullptr) ? 0 : __atomic_load_n(&p->sched_counters.switches, __ATOMIC_ACQUIRE);
}

void WakeIdleWaker(void*)
{
    bool last = false;
    for (u32 round = 1; !last; ++round)
    {
        while (__atomic_load_n(&g_wake_idle.parked, __ATOMIC_ACQUIRE) != round)
        {
            asm volatile("pause");
        }
        last = round == kWakeRoundsMax || g_wake_idle.choice + 1 >= kWakesJudgedWanted;
        __atomic_store_n(&g_wake_idle.last, last ? 1u : 0u, __ATOMIC_RELEASE);
        g_wake_idle.rounds = round;
        u64 switches[kCpuBits];
        for (u32 i = 0; i < kCpuBits; ++i)
        {
            switches[i] = SwitchesOn(i);
        }
        u32 marked = 0;
        u32 halted = 0;
        SchedIdleCpuSnapshot(&marked, &halted);
        __atomic_fetch_add(&g_wake_idle.seq, 1u, __ATOMIC_ACQ_REL);
        const bool woke = WaitQueueWakeOne(&g_wake_idle.wq) != nullptr;
        const bool moved = SchedLastCpuByTid(g_wake_idle.wakee_tid) != g_wake_idle.waker_cpu;
        // Another task may get the idle CPU between the look and the placement,
        // the more so when the host holds this vCPU up in between. A placement
        // that passes an idle CPU over leaves it alone: idle still, and with no
        // task switch since the look.
        u32 marked_after = 0;
        u32 halted_after = 0;
        SchedIdleCpuSnapshot(&marked_after, &halted_after);
        u32 untouched = halted & halted_after;
        for (u32 i = 0; i < kCpuBits; ++i)
        {
            if ((untouched & (1u << i)) != 0 && SwitchesOn(i) != switches[i])
            {
                untouched &= ~(1u << i);
            }
        }
        const bool raced = !moved && untouched == 0;
        if (woke && halted != 0 && raced)
        {
            ++g_wake_idle.raced;
        }
        else if (woke && halted != 0)
        {
            ++g_wake_idle.choice;
            g_wake_idle.taken += moved ? 1u : 0u;
            g_wake_idle.unmarked += ((halted & ~marked) != 0) ? 1u : 0u;
        }
        __atomic_store_n(&g_wake_idle.judged, round, __ATOMIC_RELEASE);
        while (__atomic_load_n(&g_wake_idle.resumed, __ATOMIC_ACQUIRE) != round)
        {
            asm volatile("pause");
        }
    }
    __atomic_fetch_sub(&g_smp_test.live, 1u, __ATOMIC_RELEASE);
    SchedExit();
}

struct CountingHog
{
    u64 units;
};
constinit CountingHog g_hogs[2] = {};

template <u32 kIndex> void CountUntilStopped(void*)
{
    while (__atomic_load_n(&g_smp_test.stop, __ATOMIC_ACQUIRE) == 0)
    {
        for (u32 i = 0; i < 64; ++i)
        {
            asm volatile("pause");
        }
        __atomic_store_n(&g_hogs[kIndex].units, g_hogs[kIndex].units + 1, __ATOMIC_RELAXED);
    }
    __atomic_fetch_sub(&g_smp_test.live, 1u, __ATOMIC_RELEASE);
    SchedExit();
}

} // namespace

void SchedWakeIdleSelfTest()
{
    const u32 busy = OnlineCpuBelow(arch::SmpCpuIdLimit());
    // With two CPUs the other one runs this test and the rest of the boot, so
    // "an idle CPU exists" cannot be arranged.
    const u32 second = (busy == kNoCpu) ? kNoCpu : OnlineCpuBelow(busy);
    if (second == kNoCpu || OnlineCpuBelow(second) == kNoCpu)
    {
        arch::SerialWrite("[sched-wakeidle-selftest] SKIP (needs 3 CPUs)\n");
        return;
    }
    g_wake_idle.waker_cpu = busy;
    g_wake_idle.wakee_tid = StartPinned(&WakeIdleWakee, "waketest-wakee", busy);
    // The waker reads the tid only after the first hand-shake, and it is
    // started after the store above.
    if (g_wake_idle.wakee_tid == 0 || StartPinned(&WakeIdleWaker, "waketest-waker", busy) == 0)
    {
        __atomic_store_n(&g_wake_idle.last, 1u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_wake_idle.judged, ~0u, __ATOMIC_RELEASE);
        while (__atomic_load_n(&g_smp_test.live, __ATOMIC_ACQUIRE) != 0)
        {
            __atomic_fetch_add(&g_wake_idle.seq, 1u, __ATOMIC_ACQ_REL);
            (void)WaitQueueWakeOne(&g_wake_idle.wq);
            SchedSleepTicks(1);
        }
        arch::SerialWrite("[sched-wakeidle-selftest] SKIP (could not start workers)\n");
        return;
    }
    while (__atomic_load_n(&g_smp_test.live, __ATOMIC_ACQUIRE) != 0)
    {
        SchedSleepTicks(1);
    }

    // The rest of the boot may keep every CPU busy, and then staying put is
    // right: only wakes that had an idle CPU to go to, and one no other task got
    // first, are judged. One in ten (rounded, so that 19 count like 20), and at
    // least one, may still miss it.
    if (g_wake_idle.choice < kWakesJudgedMin)
    {
        arch::SerialLineGuard line;
        arch::SerialWrite("[sched-wakeidle-selftest] SKIP (too few wakes had an idle CPU)");
        WriteField(" wakes=", g_wake_idle.rounds);
        WriteField(" idle_cpu_available=", g_wake_idle.choice);
        WriteField(" raced=", g_wake_idle.raced);
        arch::SerialWrite("\n");
        return;
    }
    const u32 lost = g_wake_idle.choice - g_wake_idle.taken;
    const u32 lost_allowed = (g_wake_idle.choice < 15) ? 1u : (g_wake_idle.choice + 5) / 10;
    const bool ok = lost <= lost_allowed;
    arch::SerialLineGuard line;
    arch::SerialWrite(ok ? "[sched-wakeidle-selftest] PASS" : "[sched-wakeidle-selftest] FAIL");
    WriteField(" wakes=", g_wake_idle.rounds);
    WriteField(" idle_cpu_available=", g_wake_idle.choice);
    WriteField(" idle_cpu_taken=", g_wake_idle.taken);
    WriteField(" idle_cpu_unmarked=", g_wake_idle.unmarked);
    WriteField(" raced=", g_wake_idle.raced);
    arch::SerialWrite("\n");
}

// True if `cpu_id` spent nearly all of the next ten ticks idle, so a task pinned
// there will have the CPU to itself.
static bool CpuIsFree(u32 cpu_id)
{
    u64 total0 = 0;
    u64 idle0 = 0;
    u64 total1 = 0;
    u64 idle1 = 0;
    const bool before = SchedStatsReadCpu(cpu_id, &total0, &idle0);
    SchedSleepTicks(10);
    const bool after = SchedStatsReadCpu(cpu_id, &total1, &idle1);
    return before && after && (idle1 - idle0) * 10 >= (total1 - total0) * 7;
}

void SchedTickPassSelfTest()
{
    const u32 cpu_id = OnlineCpuBelow(arch::SmpCpuIdLimit());
    if (cpu_id == kNoCpu || cpu_id == 0)
    {
        arch::SerialWrite("[sched-tickpass-selftest] SKIP (needs an online AP)\n");
        return;
    }
    constexpr u32 kWindow = 50;
    if (!CpuIsFree(cpu_id))
    {
        // Under `stress=` every CPU has queued work and a pass on every tick is
        // right, so "alone on a CPU" cannot be arranged.
        arch::SerialWrite("[sched-tickpass-selftest] SKIP (the CPU has other work)\n");
        return;
    }

    // 1. One hog alone on a CPU: there is nothing to switch to, so the tick
    // must leave the scheduler alone apart from its safety pass.
    bool started = StartPinned(&CountUntilStopped<0>, "ticktest-a", cpu_id) != 0;
    SchedSleepTicks(5);
    const u64 before = CountersOf(cpu_id).tick_entries;
    SchedSleepTicks(kWindow);
    const u64 alone = CountersOf(cpu_id).tick_entries - before;

    // 2. A second hog arrives: now the tick must keep dividing the CPU.
    started = StartPinned(&CountUntilStopped<1>, "ticktest-b", cpu_id) != 0 && started;
    SchedSleepTicks(5);
    const u64 a0 = __atomic_load_n(&g_hogs[0].units, __ATOMIC_RELAXED);
    const u64 b0 = __atomic_load_n(&g_hogs[1].units, __ATOMIC_RELAXED);
    SchedSleepTicks(kWindow);
    const u64 a = __atomic_load_n(&g_hogs[0].units, __ATOMIC_RELAXED) - a0;
    const u64 b = __atomic_load_n(&g_hogs[1].units, __ATOMIC_RELAXED) - b0;
    StopWorkers();
    if (!started)
    {
        arch::SerialWrite("[sched-tickpass-selftest] SKIP (could not start workers)\n");
        return;
    }

    // 3. A hog alone on the boot CPU, the one the soft-lockup detector watches,
    // is not stuck: the scheduler gets in and finds nothing else to run. Its
    // streak must not grow with the time it runs.
    started = StartPinned(&SpinUntilStopped, "ticktest-c", 0) != 0;
    SchedSleepTicks(kWindow);
    const u64 streak = ::duetos::diag::SoftLockupCpuStreak(0);
    StopWorkers();

    const u64 share_a = (a + b == 0) ? 0 : (a * 100) / (a + b);
    const bool ok = alone <= kWindow / 4 && share_a >= 35 && share_a <= 65 && started && streak <= kWindow / 2;
    arch::SerialLineGuard line;
    arch::SerialWrite(ok ? "[sched-tickpass-selftest] PASS" : "[sched-tickpass-selftest] FAIL");
    WriteField(" ticks=", kWindow);
    WriteField(" passes_alone=", alone);
    WriteField(" share_of_two_pct=", share_a);
    WriteField(" lockup_streak=", streak);
    arch::SerialWrite("\n");
}

namespace
{

struct YieldRestState
{
    u64 yields;
    u64 cpu_changes; // yields that came back on another CPU
};
constinit YieldRestState g_yield_rest = {};

void YieldUntilStopped(void*)
{
    u32 cpu_id = cpu::CurrentCpuIdOrBsp();
    while (__atomic_load_n(&g_smp_test.stop, __ATOMIC_ACQUIRE) == 0)
    {
        SchedYield();
        const u32 now = cpu::CurrentCpuIdOrBsp();
        __atomic_fetch_add(&g_yield_rest.yields, 1u, __ATOMIC_RELAXED);
        if (now != cpu_id)
        {
            __atomic_fetch_add(&g_yield_rest.cpu_changes, 1u, __ATOMIC_RELAXED);
        }
        cpu_id = now;
    }
    __atomic_fetch_sub(&g_smp_test.live, 1u, __ATOMIC_RELEASE);
    SchedExit();
}

// Ticks of all CPUs together, and how many of them were idle.
void SumTicks(u64* total, u64* idle)
{
    *total = 0;
    *idle = 0;
    for (u32 id = 0; id < acpi::kMaxCpus; ++id)
    {
        u64 t = 0;
        u64 i = 0;
        if (SchedStatsReadCpu(id, &t, &i))
        {
            *total += t;
            *idle += i;
        }
    }
}

} // namespace

void SchedYieldRestSelfTest()
{
    u32 cpus = 0;
    for (u32 id = 0; id < acpi::kMaxCpus; ++id)
    {
        cpus += CpuOnline(id) ? 1u : 0u;
    }
    if (cpus < 3)
    {
        arch::SerialWrite("[sched-yieldrest-selftest] SKIP (needs 3 CPUs)\n");
        return;
    }
    __atomic_fetch_add(&g_smp_test.live, 1u, __ATOMIC_RELAXED);
    if (!SchedCreate(&YieldUntilStopped, nullptr, "yieldtest").created)
    {
        __atomic_fetch_sub(&g_smp_test.live, 1u, __ATOMIC_RELAXED);
        arch::SerialWrite("[sched-yieldrest-selftest] SKIP (could not start the worker)\n");
        return;
    }

    // Other boot work can keep the CPUs busy, and then a yield has nowhere to
    // bounce to: look for a window in which most of the machine was idle.
    constexpr u32 kWindow = 50;
    constexpr u32 kWindowsMax = 8;
    bool quiet = false;
    u64 yields = 0;
    u64 changes = 0;
    for (u32 w = 0; w < kWindowsMax && !quiet; ++w)
    {
        u64 total0 = 0;
        u64 idle0 = 0;
        u64 total1 = 0;
        u64 idle1 = 0;
        const u64 yields0 = __atomic_load_n(&g_yield_rest.yields, __ATOMIC_RELAXED);
        const u64 changes0 = __atomic_load_n(&g_yield_rest.cpu_changes, __ATOMIC_RELAXED);
        SumTicks(&total0, &idle0);
        SchedSleepTicks(kWindow);
        SumTicks(&total1, &idle1);
        yields = __atomic_load_n(&g_yield_rest.yields, __ATOMIC_RELAXED) - yields0;
        changes = __atomic_load_n(&g_yield_rest.cpu_changes, __ATOMIC_RELAXED) - changes0;
        quiet = (idle1 - idle0) * 10 >= (total1 - total0) * 6;
    }
    StopWorkers();
    if (!quiet)
    {
        arch::SerialWrite("[sched-yieldrest-selftest] SKIP (the CPUs have other work)\n");
        return;
    }

    // After a yield the CPU rests, and the task goes on when some CPU next
    // enters the scheduler: at a tick, or when other work wakes that CPU. Four
    // times the ticks leaves room for the second kind. A task that hops at once
    // yields thousands of times.
    //
    // cpu_changes is printed, not judged: an idle CPU whose tick comes first
    // steals the waiting task, so the share depends on how the CPUs' ticks are
    // spaced. The limit bounds it too, a change being one kind of yield.
    const u64 limit = 4u * kWindow * cpus;
    const bool ok = yields != 0 && yields <= limit;
    arch::SerialLineGuard line;
    arch::SerialWrite(ok ? "[sched-yieldrest-selftest] PASS" : "[sched-yieldrest-selftest] FAIL");
    WriteField(" ticks=", kWindow);
    WriteField(" cpus=", cpus);
    WriteField(" yields=", yields);
    WriteField(" limit=", limit);
    WriteField(" cpu_changes=", changes);
    arch::SerialWrite("\n");
}

} // namespace duetos::sched
