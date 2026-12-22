// epoll_wait, poll and select wake when a watched timerfd is due.
//
// The wait did not know the timer's time: it slept its fixed 10-tick step and
// looked again, so a 20 ms timer was seen up to 100 ms late. Real DoEpollWait
// (linux_async_io_rig.h) and the real DoPoll and DoSelectCommon.

#include "linux_async_io_rig.h"

#include "util/nospec.h"

#include <algorithm>

namespace duetos::subsystems::linux::internal
{
namespace
{
constexpr u32 kPollIn = 0x0001u;
constexpr u32 kPollOut = 0x0004u;
constexpr u32 kPollErr = 0x0008u;
constexpr u32 kPollHup = 0x0010u;
constexpr i16 kPollNval = 0x0020;
constexpr u64 kPollMaxFds = 64;
// clang-format off: DoSelectCommon calls the two above it.
#include "ltip_ms_to_ticks.inc"
#include "ltip_sleep.inc"
#include "ltip_select.inc"
// clang-format on
} // namespace
#include "ltip_poll.inc"
} // namespace duetos::subsystems::linux::internal

namespace
{
using namespace linux_async_rig;

constexpr i64 kMs = 1'000'000;

struct PollFd
{
    i32 fd;
    i16 events;
    i16 revents;
};

i32 Timer(i64 value_ns, i64 interval_ns)
{
    const i32 fd = static_cast<i32>(li::DoTimerfdCreate(1, 0x800));
    li::Itimerspec spec{0, interval_ns, 0, value_ns};
    EXPECT_EQ(li::DoTimerfdSettime(static_cast<u64>(fd), 0, User(&spec), 0), 0);
    return fd;
}

i32 Epoll(i32 fd, u32 events)
{
    const i32 ep = static_cast<i32>(li::DoEpollCreate1(0));
    li::EpollEvent ev{events, 1};
    EXPECT_EQ(li::DoEpollCtl(static_cast<u64>(ep), 1, static_cast<u64>(fd), User(&ev)), 0);
    return ep;
}

i64 Wait(i32 ep, i64 timeout_ms)
{
    li::EpollEvent out{};
    return li::DoEpollWait(static_cast<u64>(ep), User(&out), 1, static_cast<u64>(timeout_ms));
}

i64 PollIn(i32 fd, i64 timeout_ms, i16 events = 1)
{
    PollFd entry{fd, events, 0};
    return li::DoPoll(User(&entry), 1, timeout_ms);
}

i64 SelectIn(i32 fd, i64 timeout_ms)
{
    u64 set = 1ull << fd;
    return li::DoSelectCommon(static_cast<u64>(fd) + 1, User(&set), 0, 0, timeout_ms);
}

void ExpectWaits(std::initializer_list<u64> steps)
{
    const bool same = std::equal(g_waits.begin(), g_waits.end(), steps.begin(), steps.end());
    EXPECT_TRUE(same);
    for (const u64 wait : g_waits)
    {
        if (!same)
            std::fprintf(stderr, "FAIL: waited %llu ticks\n", static_cast<unsigned long long>(wait));
    }
}

void TestWaitEndsAtTheTimer()
{
    Reset();
    EXPECT_EQ(Wait(Epoll(Timer(20 * kMs, 0), 1), -1), 1);
    ExpectWaits({2});
    Reset();
    EXPECT_EQ(PollIn(Timer(20 * kMs, 0), -1), 1);
    ExpectWaits({2});
    Reset();
    EXPECT_EQ(SelectIn(Timer(20 * kMs, 0), -1), 1);
    ExpectWaits({2});
    // Beyond one step, and with the caller's own time limit.
    Reset();
    EXPECT_EQ(Wait(Epoll(Timer(130 * kMs, 0), 1), 5000), 1);
    ExpectWaits({10, 3});
    Reset();
    EXPECT_EQ(PollIn(Timer(200 * kMs, 0), 50), 0);
    ExpectWaits({5});
}

// Nothing to wait for: the step stays as long as it was.
void TestOtherWaitsKeepTheirStep()
{
    Reset();
    const i32 disarmed = Timer(0, 0);
    EXPECT_EQ(Wait(Epoll(disarmed, 1), 200), 0);
    ExpectWaits({10, 10});
    // A timer whose events nobody asked for.
    Reset();
    const i32 unwatched = Timer(10 * kMs, 10 * kMs);
    EXPECT_EQ(PollIn(unwatched, 200, 0), 0);
    ExpectWaits({10, 10});
}

// 100 periods of a 20 ms timer in an epoll loop, in ticks of the model clock.
void TestLateness()
{
    Reset();
    const i32 fd = Timer(20 * kMs, 20 * kMs);
    const i32 ep = Epoll(fd, 1);
    std::vector<u64> late;
    u64 due = g_now_tick + 2;
    while (late.size() < 100)
    {
        g_waits.clear();
        if (Wait(ep, -1) != 1)
            break;
        u64 count = 0;
        EXPECT_EQ(li::TimerfdRead(g_fds[fd].first_cluster, User(&count), 8, true), 8);
        late.push_back(g_now_tick - due);
        due += 2 * count;
    }
    EXPECT_EQ(late.size(), 100u);
    std::sort(late.begin(), late.end());
    if (late.empty() || late.back() != 0)
        std::fprintf(stderr, "FAIL: lateness in ticks: median %llu, maximum %llu\n",
                     static_cast<unsigned long long>(late.empty() ? 0 : late[late.size() / 2]),
                     static_cast<unsigned long long>(late.empty() ? 0 : late.back()));
    EXPECT_TRUE(!late.empty() && late.back() == 0);
}
} // namespace

int main()
{
    TestWaitEndsAtTheTimer();
    TestOtherWaitsKeepTheirStep();
    TestLateness();
    return duetos_host_test::finish_main("linux_timerfd_poll_latency");
}
