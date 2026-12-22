// timerfd on its own clock, through the real DoTimerfdCreate / Settime /
// Gettime (linux_async_io_rig.h).
//
// An absolute time was stored as a count of scheduler ticks since boot: a
// CLOCK_REALTIME timer set for "now + 1 s" was due in about 57 years, and a
// CLOCK_MONOTONIC one was compared with a counter that clock_gettime does not
// report. Any clock id was accepted.
//
// Then the wall clock was read from the RTC with g_async_lock held: every CPU
// that needed the lock waited for the CMOS, and the reading had whole seconds,
// so a timer could be a second away from what clock_gettime shows.
//
// Then CLOCK_MONOTONIC and CLOCK_BOOTTIME still came from time::MonotonicNs,
// which drifts away from the vDSO page that answers clock_gettime, and a timer
// went off with its tick, up to 10 ms before its clock reached the time.

#include "linux_async_io_rig.h"

namespace
{
using namespace linux_async_rig;

void ClockWasSet()
{
    li::LinuxTimerfdClockWasSet();
}

constexpr u64 kRealtime = 0;
constexpr u64 kMonotonic = 1;
constexpr u64 kBoottime = 7;
constexpr u64 kAbstime = 1;
constexpr i64 kSec = 1'000'000'000;
constexpr i64 kWall = 1'800'000'000; // Reset(): the wall clock, in seconds
constexpr i64 kMono = 5;             // Reset(): the monotonic clock

i32 Create(u64 clock)
{
    const i64 fd = li::DoTimerfdCreate(clock, 0x800);
    EXPECT_TRUE(fd >= 3);
    return static_cast<i32>(fd);
}

i64 Arm(i32 fd, u64 flags, i64 sec, i64 nsec, i64 interval_nsec = 0)
{
    li::Itimerspec spec{0, interval_nsec, sec, nsec};
    return li::DoTimerfdSettime(static_cast<u64>(fd), flags, User(&spec), 0);
}

u64 DueTick(i32 fd)
{
    return li::g_timerfd_pool[g_fds[fd].first_cluster].next_expiry_tick;
}

u64 Now(u64 clock)
{
    return li::LinuxClockAxisNowNs(li::LinuxClassifyPosixClock(clock).axis);
}

i64 ArmAt(i32 fd, u64 abs_ns, i64 interval_nsec = 0)
{
    return Arm(fd, kAbstime, static_cast<i64>(abs_ns / kSec), static_cast<i64>(abs_ns % kSec), interval_nsec);
}

i64 Read(i32 fd, u64* count)
{
    *count = 0;
    return li::TimerfdRead(g_fds[fd].first_cluster, User(count), 8, true);
}

void TestAbsoluteTimesAreOnTheTimersClock()
{
    Reset();
    g_boottime_offset_ns = 100 * static_cast<u64>(kSec);
    const i32 wall = Create(kRealtime);
    EXPECT_EQ(Arm(wall, kAbstime, kWall + 1, 0), 0);
    EXPECT_EQ(DueTick(wall), 1100u);
    const i32 mono = Create(kMonotonic);
    EXPECT_EQ(Arm(mono, kAbstime, kMono, 500'000'000), 0);
    EXPECT_EQ(DueTick(mono), 1050u);
    const i32 boot = Create(kBoottime);
    EXPECT_EQ(Arm(boot, kAbstime, 100 + kMono, 20'000'000), 0);
    EXPECT_EQ(DueTick(boot), 1002u);
    // A relative time does not depend on the clock.
    EXPECT_EQ(Arm(wall, 0, 2, 0), 0);
    EXPECT_EQ(DueTick(wall), 1200u);
    // timerfd_gettime reports what is left.
    li::Itimerspec left{};
    EXPECT_EQ(li::DoTimerfdGettime(static_cast<u64>(mono), User(&left)), 0);
    EXPECT_EQ(left.it_value_sec, 0);
    EXPECT_EQ(left.it_value_nsec, 500'000'000);
}

void TestPastTimesExpireAtOnce()
{
    Reset();
    u64 count = 0;
    for (const u64 clock : {kRealtime, kMonotonic, kBoottime})
    {
        const i32 fd = Create(clock);
        EXPECT_EQ(Arm(fd, kAbstime, 0, 1), 0);
        EXPECT_EQ(Read(fd, &count), 8);
        EXPECT_EQ(count, 1u);
        EXPECT_EQ(Read(fd, &count), li::kEAGAIN);
    }
    // Periodic and 50 ms late: every period that has passed counts, and the
    // next one keeps the phase of the requested time.
    const i32 fd = Create(kMonotonic);
    EXPECT_EQ(Arm(fd, kAbstime, kMono - 1, 950'000'000, 20'000'000), 0);
    EXPECT_EQ(Read(fd, &count), 8);
    EXPECT_EQ(count, 3u);
    EXPECT_EQ(DueTick(fd), 1001u);
    // it_value 0 disarms, also with TFD_TIMER_ABSTIME.
    EXPECT_EQ(Arm(fd, kAbstime, 0, 0), 0);
    EXPECT_EQ(DueTick(fd), 0u);
}

void TestClockIds()
{
    Reset();
    for (const u64 clock : {u64{99}, u64{2}, u64{3}, u64{4}, u64{11}, ~u64{0}})
        EXPECT_EQ(li::DoTimerfdCreate(clock, 0), li::kEINVAL);
    // No RTC wake alarm: the same answer timer_create gives.
    for (const u64 clock : {u64{8}, u64{9}})
        EXPECT_TRUE(li::DoTimerfdCreate(clock, 0) < 0);
}

// Setting the wall clock moves absolute CLOCK_REALTIME timers and no others.
void TestClockSet()
{
    Reset();
    const i32 wall = Create(kRealtime);
    const i32 relative = Create(kRealtime);
    const i32 mono = Create(kMonotonic);
    EXPECT_EQ(Arm(wall, kAbstime, kWall + 60, 0), 0);
    EXPECT_EQ(Arm(relative, 0, 60, 0), 0);
    EXPECT_EQ(Arm(mono, kAbstime, kMono + 60, 0), 0);
    const u64 sequence = g_poll_sequence;
    g_realtime_ns += 50 * static_cast<u64>(kSec);
    ClockWasSet();
    EXPECT_EQ(DueTick(wall), 2000u);
    EXPECT_EQ(DueTick(relative), 7000u);
    EXPECT_EQ(DueTick(mono), 7000u);
    EXPECT_TRUE(g_poll_sequence != sequence); // waiters look at the new time
    // Set past the timer: due now. Set back later: it has fired, no re-arm.
    g_realtime_ns += 20 * static_cast<u64>(kSec);
    ClockWasSet();
    u64 count = 0;
    EXPECT_EQ(Read(wall, &count), 8);
    EXPECT_EQ(count, 1u);
    g_realtime_ns -= 100 * static_cast<u64>(kSec);
    ClockWasSet();
    EXPECT_EQ(DueTick(wall), 0u);
    // Re-armed with a relative time: no longer tied to the wall clock.
    EXPECT_EQ(Arm(wall, kAbstime, kWall + 500, 0), 0);
    EXPECT_EQ(Arm(wall, 0, 1, 0), 0);
    const u64 due = DueTick(wall);
    g_realtime_ns += 7 * static_cast<u64>(kSec);
    ClockWasSet();
    EXPECT_EQ(DueTick(wall), due);
}

void TestTheClockIsReadWithoutTheLock()
{
    Reset();
    const i32 wall = Create(kRealtime);
    EXPECT_EQ(Arm(wall, kAbstime, kWall + 60, 0, 20'000'000), 0);
    ClockWasSet();
    EXPECT_EQ(g_clock_reads_under_lock, 0u);
}

// 300 ms ahead of clock_gettime is 300 ms away, wherever the second stands.
void TestFractionsOfASecond()
{
    Reset();
    g_realtime_ns += 600'000'000;
    const i32 wall = Create(kRealtime);
    EXPECT_EQ(Arm(wall, kAbstime, kWall, 900'000'000), 0);
    EXPECT_EQ(DueTick(wall), 1030u);
    ClockWasSet();
    EXPECT_EQ(DueTick(wall), 1030u);
    EXPECT_EQ(Arm(wall, kAbstime, kWall, 500'000'000), 0); // 100 ms ago
    u64 count = 0;
    EXPECT_EQ(Read(wall, &count), 8);
    EXPECT_EQ(count, 1u);
}

// Another CPU sets the clock while this one is between its reading and the
// lock: the old reading must not be used.
void SetForward50Seconds()
{
    g_realtime_ns += 50 * static_cast<u64>(kSec);
    ClockWasSet();
}

void TestClockSetDuringTheReading()
{
    Reset();
    const i32 wall = Create(kRealtime);
    g_after_clock_read = SetForward50Seconds;
    EXPECT_EQ(Arm(wall, kAbstime, kWall + 60, 0), 0);
    EXPECT_TRUE(g_after_clock_read == nullptr);
    EXPECT_EQ(DueTick(wall), 2000u);
    // The same between the reading and the timers of a clock change.
    g_after_clock_read = SetForward50Seconds;
    g_realtime_ns -= 50 * static_cast<u64>(kSec);
    ClockWasSet();
    EXPECT_TRUE(g_after_clock_read == nullptr);
    EXPECT_EQ(DueTick(wall), 2000u);
}

// The vDSO page and the kernel clock are 3 s apart. The time a program asks
// for is a time of the clock it reads.
void TestTimesAreOnTheClockProgramsRead()
{
    for (const i64 ahead : {3 * kSec, -3 * kSec})
    {
        for (const u64 clock : {kMonotonic, kBoottime})
        {
            Reset();
            g_boottime_offset_ns = 100 * static_cast<u64>(kSec);
            g_vdso_ahead_ns = ahead;
            const i32 fd = Create(clock);
            u64 count = 0;
            EXPECT_EQ(ArmAt(fd, Now(clock) + 20'000'000), 0);
            EXPECT_EQ(DueTick(fd), 1002u);
            EXPECT_EQ(Read(fd, &count), li::kEAGAIN);
            EXPECT_EQ(ArmAt(fd, Now(clock) - 20'000'000), 0);
            EXPECT_EQ(Read(fd, &count), 8);
            EXPECT_EQ(count, 1u);
            EXPECT_EQ(g_clock_reads_under_lock, 0u);
        }
    }
}

// 9 ms into a tick a time 5 ms ahead is not reached at the next tick.
void TestNeverBeforeTheClockGetsThere()
{
    for (const u64 clock : {kRealtime, kMonotonic, kBoottime})
    {
        Reset();
        g_tick_phase_ns = 9'000'000;
        const i32 fd = Create(clock);
        const u64 target = Now(clock) + 5'000'000;
        EXPECT_EQ(ArmAt(fd, target), 0);
        PassTicks(1);
        EXPECT_TRUE(Now(clock) < target);
        // 0 left would mean "disarmed".
        li::Itimerspec left{};
        EXPECT_EQ(li::DoTimerfdGettime(static_cast<u64>(fd), User(&left)), 0);
        EXPECT_TRUE(left.it_value_nsec > 0);
        u64 count = 0;
        EXPECT_EQ(Read(fd, &count), li::kEAGAIN);
        PassTicks(1);
        EXPECT_TRUE(Now(clock) >= target);
        EXPECT_EQ(Read(fd, &count), 8);
        EXPECT_EQ(count, 1u);

        // The same for a blocking read and epoll_wait, which sleep to the tick.
        g_tick_phase_ns = 9'000'000;
        const u64 read_target = Now(clock) + 5'000'000;
        EXPECT_EQ(ArmAt(fd, read_target), 0);
        EXPECT_EQ(li::TimerfdRead(g_fds[fd].first_cluster, User(&count), 8, false), 8);
        EXPECT_TRUE(Now(clock) >= read_target);
        g_tick_phase_ns = 9'000'000;
        const u64 epoll_target = Now(clock) + 5'000'000;
        EXPECT_EQ(ArmAt(fd, epoll_target), 0);
        const i64 ep = li::DoEpollCreate1(0);
        li::EpollEvent ev{1, 1};
        EXPECT_EQ(li::DoEpollCtl(static_cast<u64>(ep), 1, static_cast<u64>(fd), User(&ev)), 0);
        EXPECT_EQ(li::DoEpollWait(static_cast<u64>(ep), User(&ev), 1, ~u64{0}), 1);
        EXPECT_TRUE(Now(clock) >= epoll_target);
        EXPECT_TRUE(Now(clock) < epoll_target + 10'000'000);
        EXPECT_EQ(g_clock_reads_under_lock, 0u);
    }
}

// A periodic timer counts the periods its clock has passed: none too early, and
// each within a tick.
void TestPeriodsFollowTheClock()
{
    const auto passed = [](u64 first, u64 now) { return now < first ? 0 : (now - first) / 20'000'000 + 1; };
    Reset();
    g_tick_phase_ns = 9'000'000;
    const i32 fd = Create(kMonotonic);
    const u64 first = Now(kMonotonic) + 5'000'000;
    EXPECT_EQ(ArmAt(fd, first, 20'000'000), 0);
    u64 total = 0;
    for (u32 i = 0; i < 100; ++i)
    {
        PassTicks(i % 7 == 0 ? 5 : 1);
        g_vdso_ahead_ns += 100'000; // 1 % fast
        u64 count = 0;
        (void)Read(fd, &count);
        total += count;
        const u64 now = Now(kMonotonic);
        EXPECT_TRUE(total <= passed(first, now));
        EXPECT_TRUE(total >= passed(first, now - 10'000'000));
    }
}

// timerfd_gettime, and the old value of timerfd_settime, on a periodic timer
// that has expired and was not read: the time to the next expiry, not 0, which
// means "disarmed" to a program that puts the old value back later.
void TestTimeLeftAfterAnExpiry()
{
    for (const u64 flags : {u64{0}, kAbstime})
    {
        Reset();
        const i32 fd = Create(kMonotonic);
        EXPECT_EQ(Arm(fd, flags, flags != 0 ? kMono : 0, 20'000'000, 50'000'000), 0);
        PassTicks(4);
        li::Itimerspec left{};
        EXPECT_EQ(li::DoTimerfdGettime(static_cast<u64>(fd), User(&left)), 0);
        EXPECT_EQ(left.it_value_nsec, 30'000'000);
        u64 count = 0;
        EXPECT_EQ(Read(fd, &count), 8); // still there to read
        EXPECT_EQ(count, 1u);

        EXPECT_EQ(Arm(fd, flags, flags != 0 ? kMono : 0, flags != 0 ? 60'000'000 : 20'000'000, 50'000'000), 0);
        PassTicks(4);
        li::Itimerspec old{};
        li::Itimerspec next{0, 0, 7, 0};
        EXPECT_EQ(li::DoTimerfdSettime(static_cast<u64>(fd), 0, User(&next), User(&old)), 0);
        EXPECT_EQ(old.it_value_sec, 0);
        EXPECT_EQ(old.it_value_nsec, 30'000'000);
        EXPECT_EQ(old.it_interval_nsec, 50'000'000);
        EXPECT_EQ(Read(fd, &count), li::kEAGAIN); // the new time starts afresh
        EXPECT_EQ(DueTick(fd), g_now_tick + 700);
    }
}

// The old timer comes due while timerfd_settime reads the clock for the new
// time: still not 0.
void TestOldValueWhenTheTickComesMeanwhile()
{
    Reset();
    const i32 fd = Create(kMonotonic);
    EXPECT_EQ(Arm(fd, kAbstime, kMono, 20'000'000, 50'000'000), 0);
    PassTicks(1);
    g_after_clock_read = [] { PassTicks(2); };
    li::Itimerspec old{};
    li::Itimerspec next{0, 0, kMono + 7, 0};
    EXPECT_EQ(li::DoTimerfdSettime(static_cast<u64>(fd), kAbstime, User(&next), User(&old)), 0);
    EXPECT_TRUE(g_after_clock_read == nullptr);
    EXPECT_TRUE(old.it_value_nsec > 0);
    EXPECT_EQ(old.it_interval_nsec, 50'000'000);
}

// Without a TSC the wall clock has whole seconds. A timer that finds its clock
// just short of the time must not wait for one second more.
void TestWholeSecondClock()
{
    Reset();
    g_realtime_step_ns = static_cast<u64>(kSec);
    g_tick_phase_ns = 9'000'000;
    const i32 fd = Create(kRealtime);
    const u64 target = Now(kRealtime) + static_cast<u64>(kSec);
    EXPECT_EQ(ArmAt(fd, target), 0);
    u64 count = 0;
    EXPECT_EQ(li::TimerfdRead(g_fds[fd].first_cluster, User(&count), 8, false), 8);
    EXPECT_TRUE(Now(kRealtime) >= target);
    EXPECT_TRUE(g_realtime_ns < target + 110'000'000);
}

// What every clock-setting syscall goes through (syscall_time.cpp).
i64 g_realtime_offset_ns = 0;
i64 g_published_offset_ns = 0;
void PublishRealtimeStepToVdso()
{
    g_realtime_ns += static_cast<u64>(g_realtime_offset_ns - g_published_offset_ns);
    g_published_offset_ns = g_realtime_offset_ns;
}
using li::LinuxTimerfdClockWillBeSet;
void LinuxTimerClockWasSet()
{
    ClockWasSet();
}
#include "ltfd_set_realtime_offset.inc"

void StepWallClock(i64 by_ns)
{
    SetRealtimeOffsetNs(g_realtime_offset_ns + by_ns);
}

// Ticks and clock drift apart, nobody looks at the timer, and the clock is set
// back. Whether the timer was reached is up to the clock, not to the ticks.
void TestClockSetBackAfterDrift()
{
    // 1000 ppm slow: the tick has come, the clock is 3.6 s short of the time.
    Reset();
    const i32 slow = Create(kRealtime);
    const u64 slow_target = Now(kRealtime) + 3600 * static_cast<u64>(kSec);
    EXPECT_EQ(ArmAt(slow, slow_target), 0);
    PassTicks(360'005);
    g_realtime_ns -= 3'600'000'000;
    StepWallClock(-1'000'000);
    u64 count = 0;
    EXPECT_EQ(Read(slow, &count), li::kEAGAIN);
    PassTicks(300);
    EXPECT_EQ(Read(slow, &count), li::kEAGAIN);
    PassTicks(100);
    EXPECT_TRUE(Now(kRealtime) >= slow_target);
    EXPECT_EQ(Read(slow, &count), 8);
    EXPECT_EQ(count, 1u);

    // Fast: the clock passed three periods before the first tick came.
    Reset();
    const i32 fast = Create(kRealtime);
    EXPECT_EQ(ArmAt(fast, Now(kRealtime) + 3600 * static_cast<u64>(kSec), 500'000'000), 0);
    PassTicks(359'700);
    g_realtime_ns += 4'100'000'000;
    const u64 sequence = g_poll_sequence;
    StepWallClock(-100 * kSec);
    EXPECT_TRUE(g_poll_sequence != sequence); // it is readable now
    EXPECT_EQ(Read(fast, &count), 8);
    EXPECT_EQ(count, 3u);
    EXPECT_EQ(DueTick(fast), g_now_tick + 10'040);
}

// The clock is set back just before, and just after, a timer nobody looked at
// was reached.
void TestClockSetBackAroundTheTime()
{
    Reset();
    g_tick_phase_ns = 9'000'000;
    const i32 before = Create(kRealtime);
    EXPECT_EQ(ArmAt(before, Now(kRealtime) + 5'000'000), 0);
    PassTicks(1);
    StepWallClock(-100 * kSec);
    u64 count = 0;
    EXPECT_EQ(Read(before, &count), li::kEAGAIN);
    EXPECT_EQ(DueTick(before), 1001u + 10'001u);

    const i32 after = Create(kRealtime);
    EXPECT_EQ(ArmAt(after, Now(kRealtime) + 5'000'000), 0);
    PassTicks(3);
    StepWallClock(-100 * kSec);
    EXPECT_EQ(Read(after, &count), 8);
    EXPECT_EQ(count, 1u);
    EXPECT_EQ(DueTick(after), 0u);
}

// While the timers are settled for a step, another CPU sets the clock back and
// arms one again. The reading from before says nothing about the new time.
void TestArmedAgainWhileTheClockIsRead()
{
    Reset();
    static i32 fd;
    fd = Create(kRealtime);
    EXPECT_EQ(ArmAt(fd, Now(kRealtime) + 60 * static_cast<u64>(kSec)), 0);
    g_after_clock_read = []
    {
        g_realtime_ns -= 50 * static_cast<u64>(kSec);
        EXPECT_EQ(ArmAt(fd, Now(kRealtime) + 10 * static_cast<u64>(kSec)), 0);
    };
    li::LinuxTimerfdClockWillBeSet();
    EXPECT_TRUE(g_after_clock_read == nullptr);
    u64 count = 0;
    EXPECT_EQ(Read(fd, &count), li::kEAGAIN);
    EXPECT_EQ(DueTick(fd), 2000u);
    EXPECT_EQ(g_clock_reads_under_lock, 0u);
}
} // namespace

int main()
{
    TestAbsoluteTimesAreOnTheTimersClock();
    TestPastTimesExpireAtOnce();
    TestClockIds();
    TestClockSet();
    TestTheClockIsReadWithoutTheLock();
    TestFractionsOfASecond();
    TestClockSetDuringTheReading();
    TestTimesAreOnTheClockProgramsRead();
    TestNeverBeforeTheClockGetsThere();
    TestPeriodsFollowTheClock();
    TestTimeLeftAfterAnExpiry();
    TestOldValueWhenTheTickComesMeanwhile();
    TestWholeSecondClock();
    TestClockSetBackAfterDrift();
    TestClockSetBackAroundTheTime();
    TestArmedAgainWhileTheClockIsRead();
    return duetos_host_test::finish_main("linux_timerfd_clock");
}
