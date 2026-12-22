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
    u64 store_wakes;
};

constinit IdleCpu g_idle_cpus[acpi::kMaxCpus] = {};
constinit bool g_force_c1 = false;

// Self-test only: idle CPUs that cannot MWAIT on the wake line (any guest)
// poll it instead, so the store path runs under QEMU too.
constinit bool g_poll_wait = false;

// Bounded: polling runs with IF=0 and cannot see a pending interrupt.
constexpr u32 kPollSpins = 2000;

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
// it is masked, and is taken at the caller's `sti`.
void WaitOnLine(IdleCpu& me, const cpu::PerCpu* self)
{
    Monitor(&me.line);
    if (!IdleLineStillWaiting(&me.line) || self->need_resched)
        return;
    const IdleState state = IdlePickState(me.policy, IdlePredictUs(me.predictor));
    ++me.entries[static_cast<u32>(state)];
    const u64 begin = time::ReadTsc();
    asm volatile("mwait" : : "a"(IdleMwaitHint(state)), "c"(1) : "memory");
    if (me.tsc_per_us != 0u)
        IdlePredictorRecord(me.predictor, (time::ReadTsc() - begin) / me.tsc_per_us);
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
    const bool poll = !me.policy.store_wake && __atomic_load_n(&g_poll_wait, __ATOMIC_ACQUIRE);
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
    if (poll)
    {
        for (u32 i = 0; i < kPollSpins && IdleLineStillWaiting(&me.line) && !self->need_resched; ++i)
            asm volatile("pause" : : : "memory");
    }
    else
    {
        WaitOnLine(me, self);
    }
    if (IdleLineRetire(&me.line))
    {
        __atomic_fetch_add(&me.store_wakes, 1, __ATOMIC_RELAXED);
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
    return IdleLineRequestWake(line);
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

// Static: a side that outlives the deadline must not touch a dead stack.
struct PingPong
{
    WaitQueue queue[2];
    u64 posted[2]; // rounds handed to each side; the block's sequence word
    u64 rounds_done;
    u64 slow_rounds;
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
        }
        PingPongPost(side ^ 1u);
    }
    __atomic_fetch_add(&pp.sides_done, 1, __ATOMIC_ACQ_REL);
}

u64 StoreWakesOf(u32 cpu_a, u32 cpu_b)
{
    return __atomic_load_n(&g_idle_cpus[cpu_a].store_wakes, __ATOMIC_RELAXED) +
           __atomic_load_n(&g_idle_cpus[cpu_b].store_wakes, __ATOMIC_RELAXED);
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

    PingPong& pp = g_ping_pong;
    const TaskCreateResult a = SchedCreate(&PingPongSide, reinterpret_cast<void*>(uptr{0}), "idle-wake-a");
    const TaskCreateResult b = SchedCreate(&PingPongSide, reinterpret_cast<void*>(uptr{1}), "idle-wake-b");
    const bool pinned = a.created && b.created && SchedSetAffinityByTid(a.tid, 0) == AffinityResult::Success &&
                        SchedSetAffinityByTid(b.tid, peer) == AffinityResult::Success;
    const u64 wakes_before = StoreWakesOf(0, peer);
    const u64 begin = arch::TimerTicks();
    if (pinned)
    {
        __atomic_store_n(&g_poll_wait, true, __ATOMIC_RELEASE);
        PingPongPost(0);
        while (__atomic_load_n(&pp.sides_done, __ATOMIC_ACQUIRE) != 2u &&
               arch::TimerTicks() - begin < kPingPongDeadlineTicks)
            SchedSleepTicks(1);
        __atomic_store_n(&g_poll_wait, false, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&pp.stop, true, __ATOMIC_RELEASE);

    const u64 rounds = __atomic_load_n(&pp.rounds_done, __ATOMIC_ACQUIRE);
    const u64 wakes = StoreWakesOf(0, peer) - wakes_before;
    // Boot work shares both CPUs, so some hand-offs meet a busy CPU and use the
    // interrupt. A tenth by store proves the path carried real wakes. Rounds
    // that waited for a tick are the mark of a lost wake; a host that steals
    // the CPU causes a few.
    // With idle=c1 the poll still stands in for MWAIT, so the same bar holds.
    const bool ok =
        pinned && rounds == kPingPongRounds && wakes >= kPingPongRounds / 10 && pp.slow_rounds <= kPingPongRounds / 10;
    {
        arch::SerialLineGuard guard;
        arch::SerialWrite(ok ? "[idle-wake-selftest] PASS rounds=" : "[idle-wake-selftest] FAIL rounds=");
        arch::SerialWriteHex(rounds);
        arch::SerialWrite(" store_wakes=");
        arch::SerialWriteHex(wakes);
        arch::SerialWrite(" slow=");
        arch::SerialWriteHex(pp.slow_rounds);
        arch::SerialWrite(" ticks=");
        arch::SerialWriteHex(arch::TimerTicks() - begin);
        arch::SerialWrite("\n");
    }
    if (!ok)
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, rounds);
}

} // namespace duetos::sched
