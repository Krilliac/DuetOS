#include "sched/idle.h"

#include "acpi/acpi.h"
#include "arch/x86_64/cpu.h"
#include "arch/x86_64/cpu_info.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/smp.h"
#include "arch/x86_64/timer.h"
#include "cpu/critical.h"
#include "cpu/percpu.h"
#include "debug/probes.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "time/timekeeper.h"

namespace duetos::sched
{

namespace
{

struct alignas(kIdleWakeLineBytes) IdleCpu
{
    // The monitored word, alone in its line: any other write there would end
    // the wait for nothing.
    alignas(kIdleWakeLineBytes) u32 line;

    // Owner-written, read by IdleStatsRead without a lock (counters only).
    alignas(kIdleWakeLineBytes) IdlePolicy policy;
    bool ready;
    IdlePredictor predictor;
    u32 tsc_per_us;
    u64 entries[kIdleStateCount];
    u64 store_wakes; // consumed here
    u64 mwait_wakes; // of those, consumed after an MWAIT
    u64 late_wakes;  // of those, stored long before the MWAIT ended
    u64 late_polls;  // self-test: like late_wakes, but the wait polled
    u64 stores_sent; // sent from here, to any CPU
    u64 stranded;    // waits skipped because a task was queued here
    bool asked_for_pass;
};

constinit IdleCpu g_idle_cpus[acpi::kMaxCpus] = {};
constinit bool g_force_c1 = false;

// Self-test only: the CPUs (bit per id) it runs on. One that cannot MWAIT on
// its wake line (any guest) polls it, so the store path runs under QEMU too.
// One that can polls only while g_poll_phase is set, for comparison.
constinit u32 g_poll_cpus = 0;
constinit bool g_poll_phase = false;

// Bounded: polling runs with IF=0 and cannot see a pending interrupt.
constexpr u32 kPollSpins = 2000;

void PollLine(const IdleCpu& me, const cpu::PerCpu* self)
{
    for (u32 i = 0; i < kPollSpins; ++i)
    {
        if (!IdleLineStillWaiting(&me.line) || self->need_resched)
            return;
        asm volatile("pause" : : : "memory");
    }
}

// IF=0. A task queued here with nobody to wake it would sit until the next tick
// if the CPU waited now, so ask for a pass first. The way this used to happen, a
// late reschedule interrupt that made the scheduler drop a running task for
// idle, is closed: such a pass keeps the task. IdleAsksForPass has the
// exceptions.
bool AskForPassInsteadOfWaiting(IdleCpu& me, cpu::PerCpu* self)
{
    const bool work_queued = __atomic_load_n(&self->runq_normal_len, __ATOMIC_ACQUIRE) != 0u;
    me.asked_for_pass = IdleAsksForPass(me.asked_for_pass, work_queued, self->rests_after_yield);
    if (!me.asked_for_pass)
        return false;
    __atomic_fetch_add(&me.stranded, 1, __ATOMIC_RELAXED);
    self->need_resched = true;
    return true;
}

void Monitor(const u32* line)
{
    asm volatile("monitor" : : "a"(line), "c"(0), "d"(0) : "memory");
}

IdleCpuid ReadIdleCpuid()
{
    const arch::CpuInfo& ci = arch::CpuInfoGet();
    IdleCpuid c{};
    c.intel = arch::CpuVendorIsIntel();
    c.hypervisor = arch::CpuHas(arch::kCpuFeatHypervisor);
    c.monitor = arch::CpuHas(arch::kCpuFeatMonitor);
    c.invariant_tsc = ci.invariant_tsc;
    // Skylake and later, by name: older parts have C6 errata of their own
    // (Nehalem and Westmere lose APIC EOIs) that nothing here works around.
    c.known_deep_model = ci.microarch != arch::CpuMicroarch::Unknown && ci.microarch != arch::CpuMicroarch::IntelOther;
    c.family = ci.family;
    c.model = ci.model;
    c.max_basic_leaf = ci.max_basic_leaf;
    c.leaf5_ebx = ci.cpuid5_ebx;
    c.leaf5_ecx = ci.cpuid5_ecx;
    c.leaf5_edx = ci.cpuid5_edx;
    c.leaf6_eax = ci.cpuid6_eax;
    return c;
}

const char* IdleStateName(IdleState s)
{
    switch (s)
    {
    case IdleState::C6:
        return "C6";
    case IdleState::C1E:
        return "C1E";
    case IdleState::C1:
        break;
    }
    return "C1";
}

// The wait DuetOS always had: interrupts on, hint 0, woken by interrupts.
// MWAIT ECX stays 0 here. ECX[0] is an optional extension, and a guest CPU
// that does not implement it faults on the same instruction for ever.
void WaitForInterrupt(IdleCpu& me)
{
    ++me.entries[static_cast<u32>(IdleState::C1)];
    arch::Sti();
    if (me.policy.mwait)
    {
        Monitor(&me.line);
        asm volatile("mwait" : : "a"(0), "c"(0) : "memory");
    }
    else
    {
        asm volatile("hlt" : : : "memory");
    }
}

// IF=0, line published. ECX[0] = 1: a pending interrupt ends the wait although
// it is masked, and is taken at the caller's `sti`. False when a wake came
// first and there was no MWAIT.
bool WaitOnLine(IdleCpu& me, const cpu::PerCpu* self)
{
    Monitor(&me.line);
    if (!IdleLineStillWaiting(&me.line) || self->need_resched)
        return false;
    const IdleState state = IdlePickState(me.policy, IdlePredictUs(me.predictor));
    ++me.entries[static_cast<u32>(state)];
    const u64 begin = time::ReadTsc();
    asm volatile("mwait" : : "a"(IdleMwaitHint(state)), "c"(1) : "memory");
    if (me.tsc_per_us != 0u)
        IdlePredictorRecord(me.predictor, (time::ReadTsc() - begin) / me.tsc_per_us);
    return true;
}

} // namespace

void IdleForceC1()
{
    g_force_c1 = true;
}

bool IdleC1Forced()
{
    return g_force_c1;
}

void IdleInitThisCpu()
{
    const cpu::PerCpu* self = cpu::CurrentCpu();
    if (self == nullptr || self->cpu_id >= acpi::kMaxCpus)
        return;
    IdleCpu& me = g_idle_cpus[self->cpu_id];
    me.policy = IdlePolicyFromCpuid(ReadIdleCpuid(), g_force_c1);
    // 0 until calibrated: the predictor then stays at 0 and the CPU in C1.
    me.tsc_per_us = static_cast<u32>(arch::TimerTscFrequencyHz() / 1'000'000ull);
    me.predictor = {};
    __atomic_store_n(&me.ready, true, __ATOMIC_RELEASE);
    if (self->cpu_id == 0)
    {
        arch::SerialLineGuard guard;
        arch::SerialWrite("[idle] wait=");
        arch::SerialWrite(me.policy.mwait ? "mwait" : "hlt");
        arch::SerialWrite(me.policy.store_wake ? " wake=store deepest=" : " wake=interrupt deepest=");
        arch::SerialWrite(IdleStateName(me.policy.deepest));
        arch::SerialWrite(g_force_c1 ? " (idle=c1)\n" : "\n");
    }
}

void IdleEnter()
{
    // The idle task is pinned, so the CPU cannot change under us.
    cpu::PerCpu* self = cpu::CurrentCpu();
    IdleCpu& me = g_idle_cpus[self->cpu_id];
    const bool poll = (__atomic_load_n(&g_poll_cpus, __ATOMIC_ACQUIRE) & (1u << self->cpu_id)) != 0u &&
                      (!me.policy.store_wake || __atomic_load_n(&g_poll_phase, __ATOMIC_RELAXED));
    if (!me.policy.store_wake && !poll)
    {
        WaitForInterrupt(me);
        return;
    }

    // IF=0 from publish to retire. An interrupt taken in between could switch
    // to another task with the line still open, and the next waker would store
    // to a CPU that is no longer looking.
    arch::Cli();
    IdleLinePublish(&me.line);
    bool slept = false;
    if (!AskForPassInsteadOfWaiting(me, self))
    {
        if (poll)
            PollLine(me, self);
        else
            slept = WaitOnLine(me, self);
    }
    const u32 retired = IdleLineRetire(&me.line);
    if (IdleLineWoken(retired))
    {
        __atomic_fetch_add(&me.store_wakes, 1, __ATOMIC_RELAXED);
        if (slept)
            __atomic_fetch_add(&me.mwait_wakes, 1, __ATOMIC_RELAXED);
        if ((poll || slept) && IdleWakeWasLate(retired, time::ReadTsc(), me.tsc_per_us))
            __atomic_fetch_add(poll ? &me.late_polls : &me.late_wakes, 1, __ATOMIC_RELAXED);
        self->need_resched = true; // what the reschedule interrupt would have set
    }
    if (TakeNeedResched() && !cpu::DeferPreemptIfCritical())
        Schedule();
    arch::Sti();
}

bool IdleWakeByStore(u32 cpu_id)
{
    if (cpu_id >= acpi::kMaxCpus)
        return false;
    u32* line = &g_idle_cpus[cpu_id].line;
    // Plain look first: on a guest, and for a busy CPU, the line is never
    // open and the locked compare would only bounce it. A stale "awake" costs
    // one interrupt, never a wake.
    if (__atomic_load_n(line, __ATOMIC_RELAXED) == kIdleLineAwake)
        return false;
    const u32 before = IdleLineRequestWake(line, time::ReadTsc());
    if (before == kIdleLineWaiting)
    {
        const u32 self = cpu::CurrentCpuIdOrBsp(); // a statistic: any CPU's slot will do
        __atomic_fetch_add(&g_idle_cpus[self < acpi::kMaxCpus ? self : 0u].stores_sent, 1, __ATOMIC_RELAXED);
    }
    return before != kIdleLineAwake;
}

bool IdleStatsRead(u32 cpu_id, IdleCpuStats* out)
{
    if (out == nullptr || cpu_id >= acpi::kMaxCpus)
        return false;
    const IdleCpu& c = g_idle_cpus[cpu_id];
    if (!__atomic_load_n(&c.ready, __ATOMIC_ACQUIRE))
        return false;
    out->mwait = c.policy.mwait;
    out->store_wake = c.policy.store_wake;
    out->deepest = c.policy.deepest;
    out->avg_idle_us = __atomic_load_n(&c.predictor.avg_us, __ATOMIC_RELAXED);
    for (u32 i = 0; i < kIdleStateCount; ++i)
        out->entries[i] = __atomic_load_n(&c.entries[i], __ATOMIC_RELAXED);
    out->store_wakes = __atomic_load_n(&c.store_wakes, __ATOMIC_RELAXED);
    return true;
}

namespace
{

constexpr u64 kPingPongRounds = 10000;
constexpr u64 kPingPongDeadlineTicks = 2000; // 20 s; a lost wake costs a 10 ms tick
constexpr u64 kPingPongRecheckTicks = 100;
// With MWAIT under test, blocks of MWAIT and polling take turns.
static_assert(kPingPongRounds % (2 * kIdleWakeTestBlockRounds) == 0);
// How long a side holds the ball in the rounds of IdleWakeTestHolds. An
// immediate answer mostly arrives before the other CPU reaches its wait.
constexpr u64 kPingPongHoldUs = 20;

// Static: a side that outlives the deadline must not touch a dead stack.
struct PingPong
{
    WaitQueue queue[2];
    u64 posted[2]; // rounds handed to each side; the block's sequence word
    u64 rounds_done;
    u64 slow_rounds;
    u64 hold_tsc;
    bool mwait;
    u32 sides_done;
    bool stop;
};
constinit PingPong g_ping_pong = {};

void PingPongPost(u32 side)
{
    __atomic_fetch_add(&g_ping_pong.posted[side], 1, __ATOMIC_ACQ_REL);
    arch::Cli(); // the wake contract
    WaitQueueWakeOne(&g_ping_pong.queue[side]);
    arch::Sti();
}

void PingPongSide(void* arg)
{
    PingPong& pp = g_ping_pong;
    const u32 side = static_cast<u32>(reinterpret_cast<uptr>(arg));
    const u64 half_tick_tsc = arch::TimerTscFrequencyHz() / (2u * arch::kTickFrequencyHz);
    u64 last = time::ReadTsc();
    for (u64 round = 0; round < kPingPongRounds && !__atomic_load_n(&pp.stop, __ATOMIC_ACQUIRE);)
    {
        const u64 seen = __atomic_load_n(&pp.posted[side], __ATOMIC_ACQUIRE);
        if (seen <= round)
        {
            (void)WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(&pp.queue[side], &pp.posted[side], seen,
                                                                      kPingPongRecheckTicks);
            continue;
        }
        ++round;
        if (side == 0)
        {
            const u64 now = time::ReadTsc();
            if (half_tick_tsc != 0 && round > 1 && now - last > half_tick_tsc)
                ++pp.slow_rounds;
            last = now;
            __atomic_store_n(&pp.rounds_done, round, __ATOMIC_RELEASE);
            __atomic_store_n(&g_poll_phase, (round / kIdleWakeTestBlockRounds) % 2u != 0u, __ATOMIC_RELAXED);
        }
        const u64 hold = IdleWakeTestHolds(pp.mwait, round - 1) ? pp.hold_tsc : 0u;
        for (const u64 begin = time::ReadTsc(); time::ReadTsc() - begin < hold;)
            asm volatile("pause" : : : "memory");
        PingPongPost(side ^ 1u);
    }
    __atomic_fetch_add(&pp.sides_done, 1, __ATOMIC_ACQ_REL);
}

u64 SumOverCpus(u64 IdleCpu::*counter)
{
    u64 sum = 0;
    for (const IdleCpu& c : g_idle_cpus)
        sum += __atomic_load_n(&(c.*counter), __ATOMIC_RELAXED);
    return sum;
}

// Every store sent so far must be consumed, soon: no wake may stay on a line
// its CPU never looks at again. It does not say what ended the wait; a store
// the MWAIT missed is consumed after the next tick (see late_wakes). Wakes go
// on meanwhile on bare metal, so compare against a snapshot.
bool AllStoresConsumed()
{
    const u64 sent = SumOverCpus(&IdleCpu::stores_sent);
    for (u32 tick = 0; tick < 10; ++tick)
    {
        if (SumOverCpus(&IdleCpu::store_wakes) >= sent)
            return true;
        SchedSleepTicks(1);
    }
    return false;
}

} // namespace

void IdleWakeSelfTest()
{
    u32 peer = 0;
    for (u32 id = 1; id < arch::SmpCpuIdLimit() && id < acpi::kMaxCpus; ++id)
    {
        const cpu::PerCpu* p = arch::SmpGetPercpu(id);
        if (p != nullptr && p->online && p->scheduler_ready)
        {
            peer = id;
            break;
        }
    }
    if (peer == 0)
    {
        arch::SerialWrite("[idle-wake-selftest] SKIP (needs 2 CPUs)\n");
        return;
    }

    IdleWakeTestResult r{};
    r.rounds_wanted = kPingPongRounds;
    r.mwait = g_idle_cpus[0].policy.store_wake || g_idle_cpus[peer].policy.store_wake;
    r.timed = g_idle_cpus[0].tsc_per_us != 0u && g_idle_cpus[peer].tsc_per_us != 0u;

    PingPong& pp = g_ping_pong;
    pp.mwait = r.mwait;
    pp.hold_tsc = kPingPongHoldUs * g_idle_cpus[0].tsc_per_us;
    const TaskCreateResult a = SchedCreate(&PingPongSide, reinterpret_cast<void*>(uptr{0}), "idle-wake-a");
    const TaskCreateResult b = SchedCreate(&PingPongSide, reinterpret_cast<void*>(uptr{1}), "idle-wake-b");
    const bool pinned = a.created && b.created && SchedSetAffinityByTid(a.tid, 0) == AffinityResult::Success &&
                        SchedSetAffinityByTid(b.tid, peer) == AffinityResult::Success;
    const auto both = [peer](u64 IdleCpu::*counter)
    {
        return __atomic_load_n(&(g_idle_cpus[0].*counter), __ATOMIC_RELAXED) +
               __atomic_load_n(&(g_idle_cpus[peer].*counter), __ATOMIC_RELAXED);
    };
    const u64 wakes_before = both(&IdleCpu::store_wakes);
    const u64 slept_before = both(&IdleCpu::mwait_wakes);
    const u64 late_before = both(&IdleCpu::late_wakes);
    const u64 stranded_before = SumOverCpus(&IdleCpu::stranded);
    const u64 begin = arch::TimerTicks();
    if (pinned)
    {
        __atomic_store_n(&g_poll_cpus, 1u | (1u << peer), __ATOMIC_RELEASE);
        PingPongPost(0);
        while (__atomic_load_n(&pp.sides_done, __ATOMIC_ACQUIRE) != 2u &&
               arch::TimerTicks() - begin < kPingPongDeadlineTicks)
            SchedSleepTicks(1);
        __atomic_store_n(&g_poll_cpus, 0u, __ATOMIC_RELEASE);
    }
    r.out_of_time = pinned && __atomic_load_n(&pp.sides_done, __ATOMIC_ACQUIRE) != 2u;
    __atomic_store_n(&pp.stop, true, __ATOMIC_RELEASE);

    r.rounds = __atomic_load_n(&pp.rounds_done, __ATOMIC_ACQUIRE);
    const u64 store_wakes = both(&IdleCpu::store_wakes) - wakes_before;
    r.store_wakes = r.mwait ? both(&IdleCpu::mwait_wakes) - slept_before : store_wakes;
    r.consumed = AllStoresConsumed();
    r.late_wakes = both(&IdleCpu::late_wakes) - late_before;
    r.late_polls = both(&IdleCpu::late_polls); // only this test polls
    // `slow` (rounds over half a tick) is printed, not judged: boot work on
    // the same CPUs causes them too.
    const bool ok = pinned && IdleWakeTestPassed(r);
    {
        arch::SerialLineGuard guard;
        arch::SerialWrite(ok ? "[idle-wake-selftest] PASS rounds=" : "[idle-wake-selftest] FAIL rounds=");
        arch::SerialWriteHex(r.rounds);
        arch::SerialWrite(" store_wakes=");
        arch::SerialWriteHex(store_wakes);
        if (r.mwait)
        {
            arch::SerialWrite(" mwait_wakes=");
            arch::SerialWriteHex(r.store_wakes);
        }
        arch::SerialWrite(r.consumed ? " unconsumed=no" : " unconsumed=YES");
        arch::SerialWrite(r.mwait ? " wait=mwait late=" : " wait=poll late=");
        if (r.mwait && r.timed)
            arch::SerialWriteHex(r.late_wakes);
        else
            arch::SerialWrite("unmeasured");
        arch::SerialWrite(" late_polls=");
        arch::SerialWriteHex(r.late_polls);
        arch::SerialWrite(" stranded=");
        arch::SerialWriteHex(SumOverCpus(&IdleCpu::stranded) - stranded_before);
        arch::SerialWrite(" slow=");
        arch::SerialWriteHex(pp.slow_rounds);
        arch::SerialWrite(" ticks=");
        arch::SerialWriteHex(arch::TimerTicks() - begin);
        if (r.out_of_time)
            arch::SerialWrite(" out-of-time");
        arch::SerialWrite("\n");
    }
    if (!ok)
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, r.rounds);
}

} // namespace duetos::sched
