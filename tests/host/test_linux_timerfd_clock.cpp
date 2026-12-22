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
    return duetos_host_test::finish_main("linux_timerfd_clock");
}
