// test_cpu_idle_policy.cpp -- which MWAIT state an idle CPU asks for, from
// recorded CPUID tables, and the write-to-wake line under two real threads.
// Runs kernel/sched/idle_policy.h as the kernel compiles it.

#include "host_test_helper.h"

#include "sched/idle_policy.h"

#include <atomic>
#include <chrono>
#include <thread>

using namespace duetos_host_test;
using namespace duetos::sched;
using duetos::u32;
using duetos::u64;

namespace
{

// Alder Lake client: leaf 5 = {0x40, 0x40, 0x3, 0x10102020}. Of leaf 6 EAX
// only ARAT (bit 2) matters here.
constexpr IdleCpuid kAlderLake = {
    .intel = true,
    .hypervisor = false,
    .monitor = true,
    .invariant_tsc = true,
    .known_deep_model = true,
    .family = 6,
    .model = 0x97,
    .max_basic_leaf = 0x20,
    .leaf5_ebx = 0x40,
    .leaf5_ecx = 0x3,
    .leaf5_edx = 0x10102020,
    .leaf6_eax = 0x00DF8FF7,
};

// Skylake client: leaf 5 EDX 0x11142120.
constexpr IdleCpuid Skylake()
{
    IdleCpuid c = kAlderLake;
    c.model = 0x5E;
    c.max_basic_leaf = 0x16;
    c.leaf5_edx = 0x11142120;
    c.leaf6_eax = 0x000027F7;
    return c;
}

// Zen 4: MWAIT reaches C1 only (EDX 0x11), extensions present, ARAT set.
constexpr IdleCpuid Zen4()
{
    IdleCpuid c = kAlderLake;
    c.intel = false;
    c.family = 0x19;
    c.model = 0x61;
    c.max_basic_leaf = 0x10;
    c.leaf5_edx = 0x11;
    c.leaf6_eax = 0x4;
    return c;
}

// A guest whose hypervisor hands MONITOR through but stops at leaf 4.
constexpr IdleCpuid HypervisorNoLeaf5()
{
    IdleCpuid c = kAlderLake;
    c.hypervisor = true;
    c.max_basic_leaf = 4;
    c.leaf5_ebx = 0;
    c.leaf5_ecx = 0;
    c.leaf5_edx = 0;
    c.leaf6_eax = 0;
    return c;
}

void TestIntel()
{
    for (const IdleCpuid& c : {kAlderLake, Skylake()})
    {
        const IdlePolicy p = IdlePolicyFromCpuid(c, false);
        EXPECT_TRUE(p.mwait);
        EXPECT_TRUE(p.store_wake);
        EXPECT_TRUE(p.deepest == IdleState::C6);
        EXPECT_TRUE(IdlePickState(p, 0) == IdleState::C1);
        EXPECT_TRUE(IdlePickState(p, 19) == IdleState::C1);
        EXPECT_TRUE(IdlePickState(p, 100) == IdleState::C1E);
        EXPECT_TRUE(IdlePickState(p, 300) == IdleState::C1E);
        EXPECT_TRUE(IdlePickState(p, 5000) == IdleState::C6);
    }
    EXPECT_EQ(IdleMwaitHint(IdleState::C1), u32(0x00));
    EXPECT_EQ(IdleMwaitHint(IdleState::C1E), u32(0x01));
    EXPECT_EQ(IdleMwaitHint(IdleState::C6), u32(0x20));
}

void TestIntelLimits()
{
    // Without ARAT the local timer stops below C1; the wake line still works.
    IdleCpuid c = kAlderLake;
    c.leaf6_eax &= ~(1u << 2);
    IdlePolicy p = IdlePolicyFromCpuid(c, false);
    EXPECT_TRUE(p.store_wake);
    EXPECT_TRUE(p.deepest == IdleState::C1);
    EXPECT_TRUE(IdlePickState(p, 1000000) == IdleState::C1);

    // A TSC that stops in deep states would lose time.
    c = kAlderLake;
    c.invariant_tsc = false;
    EXPECT_TRUE(IdlePolicyFromCpuid(c, false).deepest == IdleState::C1);

    // Leaf 6 not enumerated: its EAX is some other leaf's data.
    c = kAlderLake;
    c.max_basic_leaf = 5;
    EXPECT_TRUE(IdlePolicyFromCpuid(c, false).deepest == IdleState::C1);

    // A model without recorded C6 behaviour stops at C1E.
    c = kAlderLake;
    c.known_deep_model = false;
    p = IdlePolicyFromCpuid(c, false);
    EXPECT_TRUE(p.deepest == IdleState::C1E);
    EXPECT_TRUE(IdlePickState(p, 1000000) == IdleState::C1E);

    // No C6 sub-states (firmware limit), then no C1E sub-state either.
    c = kAlderLake;
    c.leaf5_edx = 0x00000020;
    EXPECT_TRUE(IdlePolicyFromCpuid(c, false).deepest == IdleState::C1E);
    c.leaf5_edx = 0x00000010;
    EXPECT_TRUE(IdlePolicyFromCpuid(c, false).deepest == IdleState::C1);

    // Without "masked interrupt breaks MWAIT", waiting with IF=0 could sleep
    // through a timer tick, and MWAIT ECX=1 faults: keep the old loop.
    c = kAlderLake;
    c.leaf5_ecx = 0x1;
    p = IdlePolicyFromCpuid(c, false);
    EXPECT_TRUE(p.mwait);
    EXPECT_FALSE(p.store_wake);
    EXPECT_TRUE(p.deepest == IdleState::C1);
    c.leaf5_ecx = 0x2; // bit 1 without the "enumerated" bit 0 means nothing
    EXPECT_FALSE(IdlePolicyFromCpuid(c, false).store_wake);

    // Monitor line larger than the wake line, or not reported.
    c = kAlderLake;
    c.leaf5_ebx = 256;
    EXPECT_FALSE(IdlePolicyFromCpuid(c, false).store_wake);
    c.leaf5_ebx = 0;
    EXPECT_FALSE(IdlePolicyFromCpuid(c, false).store_wake);

    // Parts whose MONITOR misses stores: Goldmont, Lunar Lake; and the ones
    // that need a CLFLUSH first: Dunnington, Nehalem-EX, Westmere-EX.
    for (const u32 model : {0x5Cu, 0xBDu, 0x1Du, 0x2Eu, 0x2Fu})
    {
        c = kAlderLake;
        c.model = model;
        p = IdlePolicyFromCpuid(c, false);
        EXPECT_TRUE(p.mwait);
        EXPECT_FALSE(p.store_wake);
        EXPECT_TRUE(p.deepest == IdleState::C1);
    }
}

void TestAmd()
{
    const IdlePolicy p = IdlePolicyFromCpuid(Zen4(), false);
    EXPECT_TRUE(p.mwait);
    EXPECT_TRUE(p.store_wake);
    EXPECT_TRUE(p.deepest == IdleState::C1);
    EXPECT_TRUE(IdlePickState(p, 1000000) == IdleState::C1);

    // The Intel hint numbers mean nothing on another vendor's part, whatever
    // sub-state counts it reports.
    IdleCpuid c = Zen4();
    c.leaf5_edx = 0x10102020;
    EXPECT_TRUE(IdlePolicyFromCpuid(c, false).deepest == IdleState::C1);
}

void TestHypervisorAndSwitch()
{
    IdlePolicy p = IdlePolicyFromCpuid(HypervisorNoLeaf5(), false);
    EXPECT_FALSE(p.mwait);
    EXPECT_FALSE(p.store_wake);
    EXPECT_TRUE(p.deepest == IdleState::C1);

    // A hypervisor that does pass leaf 5 through keeps the old MWAIT loop.
    // QEMU TCG advertises both extension bits and faults on ECX=1.
    IdleCpuid c = kAlderLake;
    c.hypervisor = true;
    p = IdlePolicyFromCpuid(c, false);
    EXPECT_TRUE(p.mwait);
    EXPECT_FALSE(p.store_wake);
    EXPECT_TRUE(p.deepest == IdleState::C1);

    // idle=c1 restores the old loop on bare metal.
    p = IdlePolicyFromCpuid(kAlderLake, true);
    EXPECT_TRUE(p.mwait);
    EXPECT_FALSE(p.store_wake);
    EXPECT_TRUE(p.deepest == IdleState::C1);

    c = kAlderLake;
    c.monitor = false;
    p = IdlePolicyFromCpuid(c, false);
    EXPECT_FALSE(p.mwait);
    EXPECT_FALSE(p.store_wake);
}

void TestPredictor()
{
    const IdlePolicy p = IdlePolicyFromCpuid(kAlderLake, false);
    IdlePredictor pred{};
    EXPECT_TRUE(IdlePickState(p, IdlePredictUs(pred)) == IdleState::C1);
    for (int i = 0; i < 8; ++i)
        IdlePredictorRecord(pred, 10000); // a quiet CPU: one 10 ms tick each
    EXPECT_TRUE(IdlePickState(p, IdlePredictUs(pred)) == IdleState::C6);
    IdlePredictorRecord(pred, 5); // one short idle steps straight back
    EXPECT_TRUE(IdlePickState(p, IdlePredictUs(pred)) == IdleState::C1);
    IdlePredictorRecord(pred, ~0ull);
    EXPECT_EQ(pred.last_us, u32(0xFFFFFFFF));
}

// A queued task ends the wait before it begins, once per wait. A task that has
// just yielded is queued too, but there the CPU rests: asking for a pass would
// hand it straight back, and a loop that polls with SchedYield would spin.
void TestAsksForPass()
{
    EXPECT_FALSE(IdleAsksForPass(false, false, false));
    EXPECT_TRUE(IdleAsksForPass(false, true, false));
    EXPECT_FALSE(IdleAsksForPass(true, true, false));

    bool asked = false;
    for (int wait = 0; wait < 10; ++wait)
    {
        asked = IdleAsksForPass(asked, true, true);
        EXPECT_FALSE(asked);
    }
}

// One idle CPU, one waker, no timer tick to paper over a lost wake: a wake
// that goes missing leaves both sides waiting until the deadline.
void TestNoLostWake()
{
    constexpr u32 kRounds = 50000;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    alignas(kIdleWakeLineBytes) u32 line = kIdleLineAwake;
    std::atomic<u32> work{0};
    std::atomic<u32> done{0};
    std::atomic<bool> irq{false};
    std::atomic<bool> lost{false};
    u64 stores = 0;
    u64 retired_with_wake = 0;

    const auto expired = [&] { return std::chrono::steady_clock::now() > deadline; };

    std::thread idle(
        [&]
        {
            while (done.load() < kRounds && !lost.load())
            {
                IdleLinePublish(&line);
                while (IdleLineStillWaiting(&line) && !irq.load()) // "MWAIT, ECX=1"
                {
                    if (expired())
                    {
                        lost.store(true);
                        break;
                    }
                    std::this_thread::yield();
                }
                const bool woken = IdleLineWoken(IdleLineRetire(&line));
                retired_with_wake += woken ? 1u : 0u;
                const bool interrupted = irq.exchange(false);
                if (woken || interrupted) // the scheduler pass
                    done.fetch_add(work.exchange(0));
            }
        });

    u32 posted = 0;
    for (; posted < kRounds && !lost.load(); ++posted)
    {
        work.fetch_add(1);
        if (IdleLineRequestWake(&line, posted * 0x123456789ull))
            ++stores;
        else
            irq.store(true);
        while (done.load() != posted + 1 && !lost.load())
        {
            if (expired())
                lost.store(true);
            std::this_thread::yield();
        }
    }
    idle.join();

    EXPECT_FALSE(lost.load());
    EXPECT_EQ(done.load(), kRounds);
    EXPECT_EQ(stores, retired_with_wake);
    EXPECT_TRUE(stores > kRounds / 100); // the store path really ran
}

constexpr u32 kTscPerUs = 3000;

// One wait whose waker stores at `stored` and whose owner is back at `back`.
bool WaitIsLate(u64 stored, u64 back)
{
    u32 line = kIdleLineAwake;
    IdleLinePublish(&line);
    EXPECT_EQ(IdleLineRequestWake(&line, stored), kIdleLineWaiting);
    EXPECT_FALSE(IdleLineStillWaiting(&line));
    EXPECT_EQ(IdleLineRequestWake(&line, stored + 1), kIdleLineWakeRequested);
    const u32 retired = IdleLineRetire(&line);
    EXPECT_TRUE(IdleLineWoken(retired));
    EXPECT_EQ(IdleLineRequestWake(&line, stored), kIdleLineAwake);
    return IdleWakeWasLate(retired, back, kTscPerUs);
}

// A store that does not end the MWAIT is found by its age: the wait then lasts
// until the next tick, up to 10 ms.
void TestLateWake()
{
    // The clock values include ones where the stamp on the line wraps.
    for (const u64 t : {u64(0), u64(1) << 20, u64(0xFFFFFFFFF0), ~u64(0) - 50000, u64(0x123456789ABCDEF)})
    {
        EXPECT_FALSE(WaitIsLate(t, t));
        EXPECT_FALSE(WaitIsLate(t, t + 2ull * kTscPerUs));
        EXPECT_FALSE(WaitIsLate(t, t + 290ull * kTscPerUs)); // the slowest exit, C6 on Sapphire Rapids
        EXPECT_TRUE(WaitIsLate(t, t + 600ull * kTscPerUs));
        EXPECT_TRUE(WaitIsLate(t, t + 9900ull * kTscPerUs));
        // Two CPUs' clocks may differ by a few cycles. By more than the limit
        // no wake can be judged, and that must not read as "in time".
        EXPECT_FALSE(WaitIsLate(t, t - 100));
        EXPECT_TRUE(WaitIsLate(t, t - 5000ull * kTscPerUs));
    }

    // A wait nobody stored to was ended by an interrupt: nothing was late.
    u32 line = kIdleLineAwake;
    IdleLinePublish(&line);
    const u32 retired = IdleLineRetire(&line);
    EXPECT_FALSE(IdleLineWoken(retired));
    EXPECT_FALSE(IdleWakeWasLate(retired, 1ull << 40, kTscPerUs));
}

// Without a hold the answer can beat the other CPU to its wait: a loaded guest
// showed 262 wakes by store in 10,000 rounds, where 1,000 are asked for. The
// rounds that hold must give enough of them on their own, with room to spare.
void TestSelfTestHolds()
{
    constexpr u64 kRounds = 10000;
    for (const bool mwait : {false, true})
    {
        u64 holds = 0;
        for (u64 round = 0; round < kRounds; ++round)
            holds += IdleWakeTestHolds(mwait, round) ? 1u : 0u;
        IdleWakeTestResult r{};
        r.rounds = r.rounds_wanted = kRounds;
        r.consumed = r.timed = true;
        r.mwait = mwait;
        r.store_wakes = holds / 2u; // one of the four waits of two such rounds
        EXPECT_TRUE(IdleWakeTestPassed(r));
        // A guest that never waits by the line must still fail.
        r.store_wakes = 0;
        EXPECT_FALSE(IdleWakeTestPassed(r));
        // 40 us a round: boot must not pay for more than it needs.
        EXPECT_TRUE(mwait || holds <= kRounds / 4u);
    }
}

void TestSelfTestVerdict()
{
    // A good run on a CPU that waits in MWAIT.
    IdleWakeTestResult r = {.rounds = 10000,
                            .rounds_wanted = 10000,
                            .store_wakes = 3712,
                            .consumed = true,
                            .mwait = true,
                            .timed = true,
                            .late_wakes = 0,
                            .late_polls = 0,
                            .out_of_time = false};
    EXPECT_TRUE(IdleWakeTestPassed(r));
    r.late_wakes = 1; // one long SMI is not a missed store
    EXPECT_TRUE(IdleWakeTestPassed(r));

    // MONITOR on the wrong line for every 8th wait: each store is consumed in
    // the end, by the tick, and only its age gives it away.
    r.late_wakes = 10;
    EXPECT_FALSE(IdleWakeTestPassed(r));

    // A guest whose CPUs lose their host CPU for a while: polling, which can
    // miss no store, is late just as often. That is the host, not MONITOR.
    r.late_wakes = 25;
    r.late_polls = 21;
    EXPECT_TRUE(IdleWakeTestPassed(r));
    r.late_wakes = 600; // missed stores stand out all the same
    EXPECT_FALSE(IdleWakeTestPassed(r));

    // Half of the rounds run in MWAIT: a tenth of those must go by store.
    r.late_wakes = 0;
    r.late_polls = 0;
    r.store_wakes = 500;
    EXPECT_TRUE(IdleWakeTestPassed(r));
    r.store_wakes = 499;
    EXPECT_FALSE(IdleWakeTestPassed(r));
    r.store_wakes = 3712;

    // Nobody looked for late wakes: that is not a pass.
    r.timed = false;
    EXPECT_FALSE(IdleWakeTestPassed(r));
    r.mwait = false; // the poll loop has no MWAIT to test
    EXPECT_TRUE(IdleWakeTestPassed(r));

    r.rounds = 9999;
    EXPECT_FALSE(IdleWakeTestPassed(r));
    r.rounds = 10000;
    r.store_wakes = 999;
    EXPECT_FALSE(IdleWakeTestPassed(r));
    r.store_wakes = 1000;
    r.consumed = false;
    EXPECT_FALSE(IdleWakeTestPassed(r));
}

// A guest on a busy host runs out of time before it runs out of rounds: its CPUs
// wait for a host CPU at every hand-off. Seen with two emulated CPUs on two
// cores, alone (4,418 rounds) and beside other builds (310). The numbers of
// those boots are good; a guest that stopped early for another reason is not.
void TestSelfTestVerdictOutOfTime()
{
    IdleWakeTestResult r{};
    r.rounds_wanted = 10000;
    r.consumed = true;
    r.out_of_time = true;
    r.rounds = 4418;
    r.store_wakes = 3695;
    EXPECT_TRUE(IdleWakeTestPassed(r));
    r.rounds = 310;
    r.store_wakes = 143;
    EXPECT_TRUE(IdleWakeTestPassed(r));

    r.store_wakes = 30; // under a tenth of the rounds that ran
    EXPECT_FALSE(IdleWakeTestPassed(r));
    r.store_wakes = 143;
    r.consumed = false; // a stored wake is stuck
    EXPECT_FALSE(IdleWakeTestPassed(r));
    r.consumed = true;
    r.out_of_time = false; // the sides stopped by themselves
    EXPECT_FALSE(IdleWakeTestPassed(r));
    r.out_of_time = true;

    // Too few rounds prove nothing, whatever they show.
    r.rounds = r.store_wakes = kIdleWakeTestLeastRounds;
    EXPECT_TRUE(IdleWakeTestPassed(r));
    r.rounds = r.store_wakes = kIdleWakeTestLeastRounds - 1u;
    EXPECT_FALSE(IdleWakeTestPassed(r));
    r.rounds = r.store_wakes = 0;
    EXPECT_FALSE(IdleWakeTestPassed(r));

    // With MWAIT a missed store costs a tick, so running out of time may be the
    // fault under test: every round is asked for.
    r.rounds = 9999;
    r.store_wakes = 5000;
    r.mwait = r.timed = true;
    EXPECT_FALSE(IdleWakeTestPassed(r));
}

} // namespace

int main()
{
    TestIntel();
    TestIntelLimits();
    TestAmd();
    TestHypervisorAndSwitch();
    TestPredictor();
    TestAsksForPass();
    TestNoLostWake();
    TestLateWake();
    TestSelfTestHolds();
    TestSelfTestVerdict();
    TestSelfTestVerdictOutOfTime();
    return finish_main("cpu_idle_policy");
}
