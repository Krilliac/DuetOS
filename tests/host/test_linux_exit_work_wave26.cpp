// Hosted ASan + UBSan tests for kernel/subsystems/linux/linux_exit_work.h:
// the tick-side timer accounting decision, the exit-to-user-mode work
// decision taken on IRQ / exception return to ring 3, and the
// interruptible-wait step clamp (K6: ITIMER_PROF / ITIMER_VIRTUAL never fired
// in a CPU-bound loop and pause() never woke for SIGALRM, because timers were
// only evaluated on syscall return).
//
// The model below drives the same pure functions the kernel calls, in the
// kernel's order: tick charges user/system time -> LinuxTimerWorkDue sets the
// task work bit -> the IRQ's return to ring 3 asks LinuxExitToUserWork ->
// timers expire (LinuxItimerExpire) and publish the signal bit -> delivery.

#include "host_test_helper.h"

#include "subsystems/linux/linux_exit_work.h"

using namespace duetos;
using namespace duetos::subsystems::linux::internal;

namespace
{

constexpr u64 kTickNs = 10'000'000ULL; // sched::kSchedTickNs
constexpr u32 kSigAlrm = 14;
constexpr u32 kSigVtalrm = 26;
constexpr u32 kSigProf = 27;

constexpr u64 Bit(u32 sig)
{
    return 1ULL << (sig - 1);
}

// One Linux process with one CPU-bound thread and its interval timers.
struct Model
{
    // Process CPU clocks (ticks) and timer state (syscall_timer.cpp fields).
    u64 utime = 0;
    u64 stime = 0;
    u64 mono_ns = 0;
    u64 real_deadline = 0, real_interval = 0;
    u64 virt_deadline = 0, virt_interval = 0;
    u64 prof_deadline = 0, prof_interval = 0;
    // Task work bit and signal state.
    bool task_timer_work = false;
    u64 pending = 0;
    u64 blocked = 0;
    u32 delivered[64] = {};
    u32 timer_checks = 0;

    LinuxTimerSummary Summary() const
    {
        LinuxTimerSummary s{};
        s.next_real_ns = LinuxMinDeadline(0, real_deadline);
        s.next_virt_ns = LinuxMinDeadline(0, virt_deadline);
        s.next_prof_ns = LinuxMinDeadline(0, prof_deadline);
        return s;
    }

    // LinuxAlarmCheckAndRaise, reduced to the three interval timers.
    void CheckAndRaise()
    {
        ++timer_checks;
        if (LinuxItimerExpire(real_deadline, real_interval, mono_ns))
            pending |= Bit(kSigAlrm);
        if (LinuxItimerExpire(virt_deadline, virt_interval,
                              LinuxCpuClockValueNs(kLinuxCpuClockVirt, utime, stime, kTickNs)))
            pending |= Bit(kSigVtalrm);
        if (LinuxItimerExpire(prof_deadline, prof_interval,
                              LinuxCpuClockValueNs(kLinuxCpuClockProf, utime, stime, kTickNs)))
            pending |= Bit(kSigProf);
    }

    // LinuxSignalCheckAndDeliver: one lowest unblocked signal per return.
    void Deliver()
    {
        const u64 live = pending & ~blocked;
        for (u32 s = 1; s < 64; ++s)
        {
            if ((live & Bit(s)) != 0)
            {
                pending &= ~Bit(s);
                ++delivered[s];
                return;
            }
        }
    }

    // One timer tick that interrupted the thread (user or kernel mode), then
    // that IRQ's return path.
    void Tick(bool in_user_mode)
    {
        mono_ns += kTickNs;
        if (in_user_mode)
            ++utime;
        else
            ++stime;
        // sched ChargeTaskCpuTick -> LinuxTimerTickDue
        if (LinuxTimerWorkDue(Summary(), utime, stime, kTickNs, mono_ns))
            task_timer_work = true;
        // traps.cpp ExitToUserWorkScope -> LinuxExitToUserMode
        const bool real_due = real_deadline != 0 && mono_ns >= real_deadline;
        const u32 work =
            LinuxExitToUserWork(in_user_mode, /*linux_abi=*/true, task_timer_work, real_due, pending, blocked);
        if (in_user_mode)
            task_timer_work = false; // SchedCurrentTaskTakeUserWork
        if ((work & kLinuxExitWorkTimers) != 0)
            CheckAndRaise();
        if ((work & kLinuxExitWorkSignals) != 0)
            Deliver();
    }
};

// A CPU-bound loop (no syscalls at all) gets SIGPROF from ITIMER_PROF.
void TestCpuBoundLoopGetsSigprof()
{
    Model m{};
    m.prof_deadline = 25'000'000; // setitimer(ITIMER_PROF, 25 ms, 25 ms)
    m.prof_interval = 25'000'000;
    for (int i = 0; i < 2; ++i)
        m.Tick(true);
    EXPECT_EQ(m.delivered[kSigProf], 0u); // 20 ms of CPU: not yet
    m.Tick(true);                         // 30 ms >= 25 ms
    EXPECT_EQ(m.delivered[kSigProf], 1u);
    EXPECT_EQ(m.prof_deadline, 50'000'000u); // periodic re-arm on the CPU axis
    for (int i = 0; i < 7; ++i)
        m.Tick(true);                     // 100 ms of CPU total
    EXPECT_EQ(m.delivered[kSigProf], 4u); // 25/50/75/100 ms
    // No timer armed on other axes, so nothing else was raised.
    EXPECT_EQ(m.delivered[kSigAlrm] + m.delivered[kSigVtalrm], 0u);
}

// ITIMER_VIRTUAL only advances with user time; ticks spent in the kernel are
// system time. Its expiry flagged while the task was in the kernel is
// delivered on the next return to ring 3.
void TestVirtualCountsUserTimeOnly()
{
    Model m{};
    m.virt_deadline = 20'000'000;
    for (int i = 0; i < 5; ++i)
        m.Tick(false); // 50 ms of system time
    EXPECT_EQ(m.delivered[kSigVtalrm], 0u);
    EXPECT_EQ(m.utime, 0u);
    m.Tick(true);
    EXPECT_EQ(m.delivered[kSigVtalrm], 0u); // 10 ms user
    m.Tick(true);
    EXPECT_EQ(m.delivered[kSigVtalrm], 1u); // 20 ms user
    EXPECT_EQ(m.virt_deadline, 0u);         // one-shot disarmed
}

// ITIMER_REAL in a CPU-bound loop: the IRQ return sees the real deadline.
void TestRealTimerInCpuLoop()
{
    Model m{};
    m.real_deadline = 35'000'000; // alarm at 35 ms
    for (int i = 0; i < 3; ++i)
        m.Tick(true);
    EXPECT_EQ(m.delivered[kSigAlrm], 0u);
    m.Tick(true);
    EXPECT_EQ(m.delivered[kSigAlrm], 1u);
}

// A blocked signal is raised but not delivered until unblocked; the return
// path does not run the timer check when nothing is due.
void TestBlockedAndIdle()
{
    Model m{};
    m.prof_deadline = 10'000'000;
    m.blocked = Bit(kSigProf);
    m.Tick(true);
    EXPECT_EQ(m.delivered[kSigProf], 0u);
    EXPECT_NE(m.pending & Bit(kSigProf), 0u);
    const u32 checks = m.timer_checks;
    m.Tick(true); // disarmed now: no timer work
    EXPECT_EQ(m.timer_checks, checks);
    m.blocked = 0;
    m.Tick(true);
    EXPECT_EQ(m.delivered[kSigProf], 1u);
}

void TestExitDecision()
{
    // Kernel-mode returns and non-Linux processes never take work.
    EXPECT_EQ(LinuxExitToUserWork(false, true, true, true, ~0ULL, 0), 0u);
    EXPECT_EQ(LinuxExitToUserWork(true, false, true, true, ~0ULL, 0), 0u);
    // Nothing pending and no timer: nothing.
    EXPECT_EQ(LinuxExitToUserWork(true, true, false, false, 0, 0), 0u);
    // Only blocked signals: nothing.
    EXPECT_EQ(LinuxExitToUserWork(true, true, false, false, Bit(10), Bit(10)), 0u);
    EXPECT_EQ(LinuxExitToUserWork(true, true, false, false, Bit(10), 0), kLinuxExitWorkSignals);
    EXPECT_EQ(LinuxExitToUserWork(true, true, true, false, 0, 0), kLinuxExitWorkTimers | kLinuxExitWorkSignals);
    EXPECT_EQ(LinuxExitToUserWork(true, true, false, true, 0, 0), kLinuxExitWorkTimers | kLinuxExitWorkSignals);
    // Tick decision: nothing armed never fires.
    LinuxTimerSummary s{};
    EXPECT_FALSE(LinuxTimerWorkDue(s, 1000, 1000, kTickNs, ~0ULL));
    // Cycle-3 F8 (K6): an armed THREAD_CPUTIME timer no longer flags every
    // tick of every thread (which took g_linux_timer_lock on every IRQ
    // return); it is decided per thread by LinuxThreadCpuWorkDue.
    s.thread_cpu_armed = 1;
    EXPECT_FALSE(LinuxTimerWorkDue(s, 0, 0, kTickNs, 0));
    {
        LinuxThreadCpuDeadline slots[3] = {};
        slots[1] = LinuxThreadCpuDeadline{42, 5 * kTickNs, kLinuxCpuClockProf};
        slots[2] = LinuxThreadCpuDeadline{43, 2 * kTickNs, kLinuxCpuClockVirt};
        // Owner before its deadline: no work.
        EXPECT_FALSE(LinuxThreadCpuWorkDue(slots, 3, 42, 2, 2, kTickNs));
        // Owner at its deadline (PROF = user + system): due.
        EXPECT_TRUE(LinuxThreadCpuWorkDue(slots, 3, 42, 3, 2, kTickNs));
        // Another thread of the process, however much CPU it used: no work.
        EXPECT_FALSE(LinuxThreadCpuWorkDue(slots, 3, 7, 1000, 1000, kTickNs));
        // VIRT counts user time only.
        EXPECT_FALSE(LinuxThreadCpuWorkDue(slots, 3, 43, 1, 50, kTickNs));
        EXPECT_TRUE(LinuxThreadCpuWorkDue(slots, 3, 43, 2, 0, kTickNs));
        // A disarmed slot (deadline 0) never fires, even for its tid.
        slots[1].deadline_ns = 0;
        EXPECT_FALSE(LinuxThreadCpuWorkDue(slots, 3, 42, 1000, 1000, kTickNs));
        // Slot 0 is zeroed (tid 0): tid 0 still never matches a 0 deadline.
        EXPECT_FALSE(LinuxThreadCpuWorkDue(slots, 3, 0, 1000, 1000, kTickNs));
    }
    EXPECT_EQ(LinuxMinDeadline(0, 5), 5u);
    EXPECT_EQ(LinuxMinDeadline(7, 0), 7u);
    EXPECT_EQ(LinuxMinDeadline(7, 5), 5u);
}

// pause(): the wait is bounded by the alarm deadline, wakes at/after it,
// raises SIGALRM and ends with -EINTR (LinuxInterruptibleWait loop).
void TestPauseWakesOnSigalrm()
{
    Model m{};
    m.real_deadline = 1'005'000'000; // alarm(1.005 s)
    u64 now_tick = 0;
    u32 blocks = 0;
    bool interrupted = false;
    while (blocks < 1000)
    {
        m.mono_ns = now_tick * kTickNs;
        m.CheckAndRaise(); // LinuxWaitInterrupted raises due timers first
        if ((m.pending & ~m.blocked) != 0)
        {
            interrupted = true;
            break;
        }
        const u64 step = LinuxWaitChunkTicks(now_tick, ~0ULL, 100, m.Summary().next_real_ns, m.mono_ns, kTickNs);
        EXPECT_NE(step, 0u);
        now_tick += step; // nobody else wakes the queue: full timeout
        ++blocks;
    }
    EXPECT_TRUE(interrupted);
    EXPECT_EQ(now_tick, 101u); // 1.01 s: first tick at/after the deadline
    EXPECT_EQ(blocks, 2u);     // 100-tick fallback step, then exactly 1 tick
    EXPECT_NE(m.pending & Bit(kSigAlrm), 0u);
}

void TestWaitChunk()
{
    // Own deadline only.
    EXPECT_EQ(LinuxWaitChunkTicks(10, 15, 100, 0, 0, kTickNs), 5u);
    EXPECT_EQ(LinuxWaitChunkTicks(15, 15, 100, 0, 0, kTickNs), 0u);
    EXPECT_EQ(LinuxWaitChunkTicks(10, ~0ULL, 100, 0, 0, kTickNs), 100u);
    // Real deadline rounds UP and wins when earlier.
    EXPECT_EQ(LinuxWaitChunkTicks(0, 50, 100, 25'000'001, 0, kTickNs), 3u);
    EXPECT_EQ(LinuxWaitChunkTicks(0, 2, 100, 25'000'001, 0, kTickNs), 2u);
    // Already-due real deadline: re-check after one tick, never 0.
    EXPECT_EQ(LinuxWaitChunkTicks(0, ~0ULL, 100, 5, 10, kTickNs), 1u);
    // Saturating itimer rearm never wraps.
    u64 d = ~0ULL - 5;
    EXPECT_TRUE(LinuxItimerExpire(d, ~0ULL / 2, ~0ULL));
    EXPECT_EQ(d, ~0ULL);
}

} // namespace

int main()
{
    TestCpuBoundLoopGetsSigprof();
    TestVirtualCountsUserTimeOnly();
    TestRealTimerInCpuLoop();
    TestBlockedAndIdle();
    TestExitDecision();
    TestPauseWakesOnSigalrm();
    TestWaitChunk();
    return duetos_host_test::finish_main("linux_exit_work_wave26");
}
