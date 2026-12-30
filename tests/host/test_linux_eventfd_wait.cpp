// eventfd(2): a read blocks only while the counter is zero, a write only while
// it would pass the maximum, and O_NONBLOCK (also set later with fcntl) makes
// both answer EAGAIN. A write used to wake one reader, whatever it added, and
// to cut the sum off at the maximum.
//
// The real eventfd code, with wait queues that really park.

#define LINUX_ASYNC_RIG_REAL_FDS
#define LINUX_ASYNC_RIG_REAL_WAITS
#include "linux_async_io_rig.h"

#include <vector>

namespace
{
using namespace linux_async_rig;

constexpr u64 kSemaphore = 1;
constexpr u64 kMax = ~u64{0} - 1;
constexpr u32 kIn = 0x001;
constexpr u32 kOut = 0x004;

struct Event
{
    i32 fd;
    u32 idx;

    explicit Event(u64 value, u64 flags = 0) : fd(static_cast<i32>(li::DoEventfd2(value, flags)))
    {
        EXPECT_TRUE(fd >= 3);
        idx = g_fds[fd].first_cluster;
    }
    ~Event() { Close(fd); }

    // What read() stored, or its error.
    i64 Read(bool nonblocking) const
    {
        u64 value = 0;
        const i64 rc = li::EventfdRead(idx, User(&value), 8, nonblocking);
        return rc == 8 ? static_cast<i64>(value) : rc;
    }
    i64 Write(u64 value, bool nonblocking) const { return li::EventfdWrite(idx, User(&value), 8, nonblocking); }
    u32 Ready() const
    {
        core::LinuxFdAcquired acquired{};
        EXPECT_TRUE(core::LinuxFdAcquire(&g_proc, static_cast<u32>(fd), 5, &acquired));
        const u32 ready = li::LinuxFdEpollReady(acquired, kIn | kOut, &g_proc);
        core::LinuxFdAcquiredRelease(&acquired);
        return ready;
    }
};

// Wait up to two seconds for `condition`. If it does not come, end every wait
// as a signal would, so that the threads can be joined.
template <typename F> bool Soon(F condition)
{
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (!condition())
    {
        if (std::chrono::steady_clock::now() > until)
        {
            CancelParked(true);
            return false;
        }
        std::this_thread::yield();
    }
    return true;
}

void TestSemaphoreWakesAsManyAsItCan()
{
    Reset();
    CancelParked(false);
    const Event event(0, kSemaphore);
    std::atomic<u32> done{0};
    i64 got[3] = {};
    std::vector<std::thread> readers;
    for (i64& result : got)
        readers.emplace_back(
            [&]
            {
                result = event.Read(false);
                ++done;
            });
    EXPECT_TRUE(Soon([] { return ParkedCount() == 3; }));
    EXPECT_EQ(event.Write(2, false), 8);
    EXPECT_TRUE(Soon([&] { return done == 2; }));
    // The third goes back to sleep; one more token frees it.
    EXPECT_TRUE(Soon([] { return ParkedCount() == 1; }));
    EXPECT_EQ(event.Write(1, false), 8);
    EXPECT_TRUE(Soon([&] { return done == 3; }));
    for (std::thread& reader : readers)
        reader.join();
    for (const i64 result : got)
        EXPECT_EQ(result, 1);
    CancelParked(false);
    EXPECT_EQ(event.Ready(), kOut);
}

void TestNonblock()
{
    Reset();
    CancelParked(true); // a wait would end at once, with EINTR
    const Event event(0);
    EXPECT_EQ(event.Read(true), -11);
    EXPECT_EQ(event.Read(false), -4);
    // The first argument is an unsigned int: the rest of the register is noise.
    const Event wide(~u64{0});
    EXPECT_EQ(wide.Read(true), 0xFFFFFFFF);
    // Created with EFD_NONBLOCK, cleared with fcntl: the description decides.
    const Event cleared(0, 0x800);
    EXPECT_EQ(cleared.Read(false), -4);
    EXPECT_EQ(event.Write(5, true), 8);
    EXPECT_EQ(event.Read(true), 5);
    CancelParked(false);
}

void TestWriteNeverLosesCounts()
{
    Reset();
    CancelParked(true);
    const Event event(0);
    EXPECT_EQ(event.Write(~u64{0}, true), -22);
    EXPECT_EQ(event.Write(kMax, true), 8);
    EXPECT_EQ(event.Ready(), kIn);
    EXPECT_EQ(event.Write(0, true), 8);
    EXPECT_EQ(event.Write(1, true), -11);
    EXPECT_EQ(event.Write(1, false), -4);
    EXPECT_EQ(event.Write(kMax, true), -11);
    EXPECT_EQ(static_cast<u64>(event.Read(true)), kMax);
    EXPECT_EQ(event.Ready(), kOut);
    CancelParked(false);

    EXPECT_EQ(event.Write(kMax - 1, false), 8);
    EXPECT_EQ(event.Ready(), kIn | kOut);
    std::atomic<u32> done{0};
    i64 wrote[2] = {};
    std::vector<std::thread> writers;
    for (i64& result : wrote)
        writers.emplace_back(
            [&]
            {
                result = event.Write(2, false);
                ++done;
            });
    EXPECT_TRUE(Soon([] { return ParkedCount() == 2; }));
    const u64 polls = __atomic_load_n(&g_poll_sequence, __ATOMIC_ACQUIRE);
    EXPECT_EQ(static_cast<u64>(event.Read(false)), kMax - 1);
    EXPECT_TRUE(__atomic_load_n(&g_poll_sequence, __ATOMIC_ACQUIRE) != polls);
    EXPECT_TRUE(Soon([&] { return done == 2; }));
    for (std::thread& writer : writers)
        writer.join();
    EXPECT_EQ(wrote[0], 8);
    EXPECT_EQ(wrote[1], 8);
    CancelParked(true);
    EXPECT_EQ(event.Read(true), 4);
    CancelParked(false);
}

// EPOLLET: room that came back between two waits is an event, also when the
// waiter never saw the counter full.
void TestRoomIsAnEdge()
{
    Reset();
    CancelParked(false);
    const Event event(0);
    const i32 ep = static_cast<i32>(li::DoEpollCreate1(0));
    li::EpollEvent ev{kOut | (1u << 31), 1};
    EXPECT_EQ(li::DoEpollCtl(static_cast<u64>(ep), 1, static_cast<u64>(event.fd), User(&ev)), 0);
    const auto wait = [&]
    {
        li::EpollEvent out[2] = {};
        return li::DoEpollWait(static_cast<u64>(ep), User(out), 2, 0);
    };
    EXPECT_EQ(wait(), 1);
    EXPECT_EQ(wait(), 0);
    EXPECT_EQ(event.Write(kMax, true), 8);
    EXPECT_EQ(event.Write(1, true), -11);
    EXPECT_EQ(static_cast<u64>(event.Read(true)), kMax);
    EXPECT_EQ(wait(), 1);
    EXPECT_EQ(wait(), 0);
    Close(ep);
}

// Every token written is read once, from the bottom and against the maximum.
void TestTokensAreConserved(u64 start)
{
    Reset();
    CancelParked(false);
    const Event event(0, kSemaphore);
    EXPECT_EQ(event.Write(start, true), 8);
    constexpr u32 kThreads = 3;
    constexpr u32 kRounds = 2000;
    std::atomic<u32> done{0};
    std::vector<std::thread> threads;
    for (u32 i = 0; i < kThreads; ++i)
    {
        threads.emplace_back(
            [&]
            {
                for (u32 round = 0; round < kRounds; ++round)
                    EXPECT_EQ(event.Read(false), 1);
                ++done;
            });
        threads.emplace_back(
            [&]
            {
                for (u32 round = 0; round < kRounds / 2; ++round)
                    EXPECT_EQ(event.Write(2, false), 8);
                ++done;
            });
    }
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(20);
    while (done < 2 * kThreads && std::chrono::steady_clock::now() < until)
        std::this_thread::yield();
    EXPECT_EQ(done.load(), 2 * kThreads);
    CancelParked(true);
    for (std::thread& thread : threads)
        thread.join();
    CancelParked(false);
    EXPECT_EQ(event.Ready(), start == 0 ? kOut : kIn);
}
} // namespace

int main()
{
    TestSemaphoreWakesAsManyAsItCan();
    TestNonblock();
    TestWriteNeverLosesCounts();
    TestRoomIsAnEdge();
    TestTokensAreConserved(0);
    TestTokensAreConserved(kMax);
    return ::duetos_host_test::finish_main("test_linux_eventfd_wait");
}
