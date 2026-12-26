// epoll(7): closing the last descriptor of an open file description takes it
// out of every interest list. The watch held references of its own, so a pipe
// or socket stayed open after close(): the peer never saw the end, epoll_wait
// went on reporting it, EPOLL_CTL_DEL could no longer name it, and after 16 of
// them EPOLL_CTL_ADD failed.
//
// The real epoll, pipe and eventfd code on the real descriptor core.

#define LINUX_ASYNC_RIG_REAL_FDS
#include "linux_async_io_rig.h"

#include <atomic>
#include <thread>

namespace
{
using namespace linux_async_rig;

constexpr u32 kIn = 0x001;
constexpr u32 kOut = 0x004;
constexpr u64 kAdd = 1;
constexpr u64 kDel = 2;
constexpr u32 kWatchCap = 16;

i32 NewEpoll()
{
    const i64 fd = li::DoEpollCreate1(0);
    EXPECT_TRUE(fd >= 3);
    return static_cast<i32>(fd);
}

i32 NewEventfd(u64 value)
{
    return static_cast<i32>(li::DoEventfd2(value, 0));
}

i64 Ctl(i32 ep, u64 op, i32 fd, u32 events = kIn)
{
    li::EpollEvent ev{events, static_cast<u64>(fd)};
    return li::DoEpollCtl(static_cast<u64>(ep), op, static_cast<u64>(fd), User(&ev));
}

// epoll_wait(timeout 0)
i64 Poll(i32 ep)
{
    li::EpollEvent out[kWatchCap] = {};
    return li::DoEpollWait(static_cast<u64>(ep), User(out), kWatchCap, 0);
}

u32 Watches(i32 ep)
{
    return li::g_epoll_pool[g_fds[ep].first_cluster].watch_count;
}

struct Pipe
{
    i32 read_fd;
    i32 write_fd;
    u32 idx;
};

Pipe OpenPipe()
{
    u32 fds[2] = {};
    EXPECT_EQ(li::DoPipe2(User(fds), 0), 0);
    return {static_cast<i32>(fds[0]), static_cast<i32>(fds[1]), g_fds[fds[0]].first_cluster};
}

// What read() on the pipe gives without waiting: 0 = end of file.
i64 ReadPipe(u32 idx)
{
    u8 byte = 0;
    return ipc::PipeTryReadKernel(idx, &byte, 1);
}

void TestClosedPipeEndReachesThePeer()
{
    Reset();
    const i32 ep = NewEpoll();
    const Pipe pipe = OpenPipe();
    EXPECT_EQ(Ctl(ep, kAdd, pipe.write_fd, kOut), 0);
    EXPECT_EQ(Poll(ep), 1);
    EXPECT_EQ(ReadPipe(pipe.idx), -11);
    Close(pipe.write_fd);
    EXPECT_EQ(ReadPipe(pipe.idx), 0);
    EXPECT_EQ(Poll(ep), 0);
    EXPECT_EQ(Watches(ep), 0u);
    Close(pipe.read_fd);
    Close(ep);
    EXPECT_EQ(LiveDescriptions(), 0u);
}

void TestSeventeenClosesLeaveRoom()
{
    Reset();
    const i32 ep = NewEpoll();
    for (u32 round = 0; round < 3 * kWatchCap; ++round)
    {
        const i32 fd = NewEventfd(1);
        EXPECT_TRUE(fd >= 3);
        EXPECT_EQ(Ctl(ep, kAdd, fd), 0);
        EXPECT_EQ(Poll(ep), 1);
        Close(fd);
        EXPECT_EQ(Poll(ep), 0);
    }
}

// The description lives on in a dup or in another process, and so does the
// watch; the last close ends both.
void TestSiblingKeepsTheWatch()
{
    Reset();
    const i32 ep = NewEpoll();
    const i32 fd = NewEventfd(1);
    const i32 dup = core::LinuxFdDuplicateLowest(&g_proc, static_cast<u32>(fd), 3, false);
    EXPECT_TRUE(dup > fd);
    EXPECT_EQ(Ctl(ep, kAdd, fd), 0);
    Close(fd);
    EXPECT_EQ(Poll(ep), 1);
    Close(dup);
    EXPECT_EQ(Poll(ep), 0);
    EXPECT_EQ(Watches(ep), 0u);

    // In flight to another process (SCM_RIGHTS, fork).
    const i32 sent = NewEventfd(1);
    EXPECT_EQ(Ctl(ep, kAdd, sent), 0);
    core::LinuxFdTransfer transfer{};
    EXPECT_TRUE(core::LinuxFdExport(&g_proc, static_cast<u32>(sent), &transfer));
    Close(sent);
    EXPECT_EQ(Poll(ep), 1);
    core::LinuxFdTransferRelease(&transfer);
    EXPECT_EQ(Poll(ep), 0);
}

// Every way to lose the last descriptor counts, not only close().
void TestEveryWayToClose()
{
    Reset();
    const i32 ep = NewEpoll();
    const i32 other = NewEventfd(0);
    const i32 replaced = NewEventfd(1);
    EXPECT_EQ(Ctl(ep, kAdd, replaced), 0);
    EXPECT_TRUE(core::LinuxFdDuplicateExact(&g_proc, static_cast<u32>(other), static_cast<u32>(replaced), false));
    EXPECT_EQ(Poll(ep), 0);
    EXPECT_EQ(Watches(ep), 0u);

    const i32 cloexec = static_cast<i32>(li::DoEventfd2(1, 0x80000));
    EXPECT_EQ(Ctl(ep, kAdd, cloexec), 0);
    core::LinuxFdDetached detached[16]{};
    EXPECT_EQ(core::LinuxFdDetachCloexec(&g_proc, detached, 16), 1u);
    core::LinuxFdDetachedRelease(&detached[0]);
    EXPECT_EQ(Watches(ep), 0u);
}

// One description in two epoll sets, and twice in one under two numbers.
void TestAllSetsForgetIt()
{
    Reset();
    const i32 first = NewEpoll();
    const i32 second = NewEpoll();
    const i32 fd = NewEventfd(1);
    const i32 dup = core::LinuxFdDuplicateLowest(&g_proc, static_cast<u32>(fd), 3, false);
    const i32 stays = NewEventfd(1);
    EXPECT_EQ(Ctl(first, kAdd, fd), 0);
    EXPECT_EQ(Ctl(first, kAdd, dup), 0);
    EXPECT_EQ(Ctl(first, kAdd, stays), 0);
    EXPECT_EQ(Ctl(second, kAdd, dup), 0);
    // Deleted while the descriptor is open, as programs that follow the advice
    // of epoll(7) do.
    EXPECT_EQ(Ctl(second, kDel, dup), 0);
    EXPECT_EQ(Ctl(second, kAdd, fd), 0);
    Close(fd);
    EXPECT_EQ(Watches(first), 3u);
    EXPECT_EQ(Watches(second), 1u);
    Close(dup);
    EXPECT_EQ(Watches(first), 1u);
    EXPECT_EQ(Watches(second), 0u);
    EXPECT_EQ(Poll(first), 1);
    Close(first);
    EXPECT_EQ(Poll(second), 0);
    Close(second);
    Close(stays);
    EXPECT_EQ(LiveDescriptions(), 0u);
}

// A failed ADD (already there, no room) leaves nothing behind.
void TestFailedAddHoldsNothing()
{
    Reset();
    const i32 ep = NewEpoll();
    const i32 fd = NewEventfd(1);
    EXPECT_EQ(Ctl(ep, kAdd, fd), 0);
    EXPECT_EQ(Ctl(ep, kAdd, fd), -17);
    Close(fd);
    EXPECT_EQ(Watches(ep), 0u);
    Close(ep);
    EXPECT_EQ(LiveDescriptions(), 0u);
}

// Stack bytes that the last close of a description takes, when `sets` epoll sets
// hold it under `names` descriptors each.
u64 CloseStackBytes(u32 sets, u32 names)
{
    Reset();
    i32 ep[8] = {};
    i32 fd[13] = {};
    for (u32 s = 0; s < sets; ++s)
        ep[s] = NewEpoll();
    fd[0] = NewEventfd(1);
    for (u32 n = 1; n < names; ++n)
        fd[n] = core::LinuxFdDuplicateLowest(&g_proc, static_cast<u32>(fd[0]), 3, false);
    for (u32 s = 0; s < sets; ++s)
        for (u32 n = 0; n < names; ++n)
            EXPECT_EQ(Ctl(ep[s], kAdd, fd[n]), 0);
    for (u32 n = 1; n < names; ++n)
        Close(fd[n]);
    EXPECT_EQ(Watches(ep[0]), names);
    const char* const top = static_cast<const char*>(__builtin_frame_address(0));
    t_stack_low = top;
    Close(fd[0]);
    const u64 used = static_cast<u64>(top - t_stack_low);
    t_stack_low = nullptr;
    for (u32 s = 0; s < sets; ++s)
        EXPECT_EQ(Watches(ep[s]), 0u);
    EXPECT_EQ(LiveDescriptions(), sets);
    return used;
}

// Dropping one watch must not start the search for the next one inside itself:
// the kernel stack would hold a few kilobytes for each of up to 128 watches.
void TestCloseDoesNotNest()
{
    const u64 one = CloseStackBytes(1, 1);
    EXPECT_TRUE(one != 0);
    EXPECT_EQ(CloseStackBytes(1, 2), one);
    EXPECT_EQ(CloseStackBytes(6, 7), one);
    EXPECT_EQ(CloseStackBytes(8, 5), one);
}

// One thread closes what another is waiting on, while a third adds and drops
// watches of its own: no watch and no description may be left over.
void TestCloseAgainstWait()
{
    Reset();
    const i32 ep = NewEpoll();
    std::atomic<bool> stop{false};
    std::thread waiter(
        [&]
        {
            while (!stop.load(std::memory_order_acquire))
                (void)Poll(ep);
        });
    const auto churn = [&]
    {
        for (u32 round = 0; round < 3000; ++round)
        {
            const i32 fd = NewEventfd(1);
            if (fd < 3)
                continue;
            (void)Ctl(ep, kAdd, fd);
            if (round % 3 == 0)
                (void)Ctl(ep, kDel, fd);
            Close(fd);
        }
    };
    std::thread closer(churn);
    std::thread second(churn);
    closer.join();
    second.join();
    stop.store(true, std::memory_order_release);
    waiter.join();
    EXPECT_EQ(Watches(ep), 0u);
    EXPECT_EQ(LiveDescriptions(), 1u);
    // The descriptor is closed while it is being added.
    for (u32 round = 0; round < 1000; ++round)
    {
        const i32 fd = NewEventfd(1);
        std::thread other([&] { Close(fd); });
        const i64 added = Ctl(ep, kAdd, fd);
        other.join();
        EXPECT_TRUE(added == 0 || added == -9);
        if (Watches(ep) != 0)
            break;
    }
    EXPECT_EQ(Watches(ep), 0u);
    EXPECT_EQ(LiveDescriptions(), 1u);
    // The epoll set itself is closed while another thread closes its sources.
    for (u32 round = 0; round < 1000; ++round)
    {
        const i32 set = NewEpoll();
        const i32 fd = NewEventfd(1);
        EXPECT_EQ(Ctl(set, kAdd, fd), 0);
        std::thread other([&] { Close(fd); });
        Close(set);
        other.join();
        if (LiveDescriptions() != 1)
            break;
    }
    EXPECT_EQ(LiveDescriptions(), 1u);
}
} // namespace

int main()
{
    TestClosedPipeEndReachesThePeer();
    TestSeventeenClosesLeaveRoom();
    TestSiblingKeepsTheWatch();
    TestEveryWayToClose();
    TestAllSetsForgetIt();
    TestFailedAddHoldsNothing();
    TestCloseDoesNotNest();
    TestCloseAgainstWait();
    return ::duetos_host_test::finish_main("test_linux_epoll_close");
}
