// EPOLLET and EPOLLONESHOT, through the real DoEpollCtl / DoEpollWait on real
// pipes, eventfds and timerfds (linux_async_io_rig.h).
//
// The bits were stored and never looked at: an edge-triggered program got the
// same "writable" event from every epoll_wait on an idle connection and spun,
// and a one-shot event was handed out again before it was re-armed.

#include "linux_async_io_rig.h"

namespace
{
using namespace linux_async_rig;

constexpr u32 kIn = 0x001;
constexpr u32 kOut = 0x004;
constexpr u32 kHup = 0x010;
constexpr u32 kRdHup = 0x2000;
constexpr u32 kExclusive = 1u << 28;
constexpr u32 kOneShot = 1u << 30;
constexpr u32 kEdge = 1u << 31;
constexpr u64 kAdd = 1;
constexpr u64 kDel = 2;
constexpr u64 kMod = 3;

i32 g_ep = -1;

struct Pipe
{
    i32 read_fd;
    i32 write_fd;
    u32 idx;
};

Pipe OpenPipe()
{
    u32 fds[2] = {};
    EXPECT_EQ(li::DoPipe2(User(fds), 0x800), 0);
    return {static_cast<i32>(fds[0]), static_cast<i32>(fds[1]), g_fds[fds[0]].first_cluster};
}

void Put(const Pipe& pipe, u64 bytes)
{
    const std::vector<u8> data(bytes, 'x');
    u64 done = 0;
    while (done < bytes)
    {
        const i64 n = ipc::PipeTryWriteKernel(pipe.idx, data.data() + done, bytes - done);
        if (n <= 0)
            break;
        done += static_cast<u64>(n);
    }
    EXPECT_EQ(done, bytes);
}

i64 Take(const Pipe& pipe, u64 bytes)
{
    std::vector<u8> data(bytes);
    return ipc::PipeTryReadKernel(pipe.idx, data.data(), bytes);
}

i64 Ctl(u64 op, i32 fd, u32 events)
{
    li::EpollEvent ev{events, static_cast<u64>(fd)};
    return li::DoEpollCtl(static_cast<u64>(g_ep), op, static_cast<u64>(fd), User(&ev));
}

// epoll_wait(timeout 0): the number of events; `mask` gets the first one's.
i64 Poll(u32* mask = nullptr, u64 maxevents = 8)
{
    li::EpollEvent out[8] = {};
    const i64 n = li::DoEpollWait(static_cast<u64>(g_ep), User(out), maxevents, 0);
    if (mask != nullptr)
        *mask = n > 0 ? out[0].events : 0;
    return n;
}

void Begin()
{
    Reset();
    g_ep = static_cast<i32>(li::DoEpollCreate1(0));
    EXPECT_TRUE(g_ep >= 3);
}

void TestOneShot()
{
    Begin();
    const Pipe pipe = OpenPipe();
    Put(pipe, 4);
    EXPECT_EQ(Ctl(kAdd, pipe.read_fd, kIn | kOneShot), 0);
    EXPECT_EQ(Poll(), 1);
    // Disabled: neither the unread bytes nor new ones are reported.
    EXPECT_EQ(Poll(), 0);
    Put(pipe, 4);
    EXPECT_EQ(Poll(), 0);
    EXPECT_EQ(Ctl(kMod, pipe.read_fd, kIn | kOneShot), 0);
    EXPECT_EQ(Poll(), 1);
    EXPECT_EQ(Poll(), 0);
    // A watch that did not fit into the caller's array keeps its event.
    const Pipe second = OpenPipe();
    Put(second, 1);
    EXPECT_EQ(Ctl(kMod, pipe.read_fd, kIn | kOneShot), 0);
    EXPECT_EQ(Ctl(kAdd, second.read_fd, kIn | kOneShot), 0);
    EXPECT_EQ(Poll(nullptr, 1), 1);
    EXPECT_EQ(Poll(nullptr, 1), 1);
    EXPECT_EQ(Poll(nullptr, 1), 0);
}

void TestIdleWritableIsReportedOnce()
{
    Begin();
    const Pipe pipe = OpenPipe();
    u32 mask = 0;
    EXPECT_EQ(Ctl(kAdd, pipe.write_fd, kOut | kEdge), 0);
    EXPECT_EQ(Poll(&mask), 1);
    EXPECT_EQ(mask, kOut);
    EXPECT_EQ(Poll(), 0);
    EXPECT_EQ(Poll(), 0);
    // The registration a program makes for a connection.
    g_sockets[0].writable = true;
    const i32 sock = OpenFake(6, 0);
    EXPECT_EQ(Ctl(kAdd, sock, kIn | kOut | kRdHup | kEdge), 0);
    EXPECT_EQ(Poll(&mask), 1);
    EXPECT_EQ(mask, kOut);
    EXPECT_EQ(Poll(), 0);
    // Without EPOLLET nothing changes: reported for as long as it is true.
    EXPECT_EQ(Ctl(kMod, sock, kIn | kOut), 0);
    EXPECT_EQ(Poll(), 1);
    EXPECT_EQ(Poll(), 1);
}

void TestNewDataIsANewEvent()
{
    Begin();
    const Pipe pipe = OpenPipe();
    EXPECT_EQ(Ctl(kAdd, pipe.read_fd, kIn | kEdge), 0);
    EXPECT_EQ(Poll(), 0);
    Put(pipe, 10);
    EXPECT_EQ(Poll(), 1);
    EXPECT_EQ(Poll(), 0);
    // More data while the first is still unread.
    Put(pipe, 1);
    EXPECT_EQ(Poll(), 1);
    EXPECT_EQ(Poll(), 0);
    // Drained, then filled again before the next wait: no scan saw it empty.
    EXPECT_EQ(Take(pipe, 100), 11);
    Put(pipe, 5);
    EXPECT_EQ(Poll(), 1);
    EXPECT_EQ(Poll(), 0);
    // One read() moves at most 256 bytes here, so a short count does not mean
    // "empty" and a read that leaves bytes behind has to report them again.
    EXPECT_EQ(Take(pipe, 100), 5);
    Put(pipe, 600);
    EXPECT_EQ(Poll(), 1);
    EXPECT_EQ(Take(pipe, 256), 256);
    EXPECT_EQ(Poll(), 1);
    EXPECT_EQ(Take(pipe, 1000), 344);
    EXPECT_EQ(Poll(), 0);
    // End of file is a change too.
    ipc::PipeReleaseWrite(pipe.idx);
    EXPECT_EQ(Poll(), 1);
    EXPECT_EQ(Poll(), 0);
}

void TestSpaceAfterAFullPipe()
{
    Begin();
    const Pipe pipe = OpenPipe();
    EXPECT_EQ(Ctl(kAdd, pipe.write_fd, kOut | kEdge), 0);
    EXPECT_EQ(Poll(), 1);
    Put(pipe, ipc::kPipeBufBytes);
    // Full and drained again before the next wait.
    EXPECT_EQ(Take(pipe, 100), 100);
    EXPECT_EQ(Poll(), 1);
    EXPECT_EQ(Poll(), 0);
}

// A program that peeks at an incomplete message and goes back to epoll_wait
// must sleep there until more of it arrives; the writer has no news either.
void TestLookingAtDataIsNoEvent()
{
    Begin();
    const Pipe pipe = OpenPipe();
    const Pipe copy = OpenPipe();
    EXPECT_EQ(Ctl(kAdd, pipe.read_fd, kIn | kEdge), 0);
    EXPECT_EQ(Ctl(kAdd, pipe.write_fd, kOut | kEdge), 0);
    Put(pipe, 10);
    EXPECT_EQ(Poll(), 2);
    EXPECT_EQ(Poll(), 0);
    for (u32 round = 0; round < 3; ++round)
    {
        u8 seen[16] = {};
        EXPECT_EQ(ipc::PipeTryPeekKernel(pipe.idx, 0, seen, sizeof(seen)), 10);
        EXPECT_EQ(Poll(), 0);
        EXPECT_EQ(ipc::PipeTryTeeFromPipe(copy.idx, pipe.idx, 16), 10);
        EXPECT_EQ(Poll(), 0);
    }
    Put(pipe, 1);
    u32 mask = 0;
    EXPECT_TRUE(Poll(&mask) >= 1);
    EXPECT_EQ(mask, kIn);
}

void TestReArming()
{
    Begin();
    const Pipe pipe = OpenPipe();
    Put(pipe, 1);
    EXPECT_EQ(Ctl(kAdd, pipe.read_fd, kIn | kEdge), 0);
    EXPECT_EQ(Poll(), 1);
    EXPECT_EQ(Poll(), 0);
    // EPOLL_CTL_MOD, and DEL plus ADD, look at the descriptor afresh.
    EXPECT_EQ(Ctl(kMod, pipe.read_fd, kIn | kEdge), 0);
    EXPECT_EQ(Poll(), 1);
    EXPECT_EQ(Poll(), 0);
    EXPECT_EQ(Ctl(kDel, pipe.read_fd, 0), 0);
    EXPECT_EQ(Ctl(kAdd, pipe.read_fd, kIn | kEdge), 0);
    EXPECT_EQ(Poll(), 1);
    EXPECT_EQ(Poll(), 0);
}

void TestOtherKinds()
{
    Begin();
    // eventfd: every write is an event, read or not.
    const i32 efd = static_cast<i32>(li::DoEventfd2(0, 0x800));
    const u32 efd_idx = g_fds[efd].first_cluster;
    u64 one = 1;
    EXPECT_EQ(Ctl(kAdd, efd, kIn | kEdge), 0);
    EXPECT_EQ(Poll(), 0);
    EXPECT_EQ(li::EventfdWrite(efd_idx, User(&one), 8, true), 8);
    EXPECT_EQ(Poll(), 1);
    EXPECT_EQ(Poll(), 0);
    EXPECT_EQ(li::EventfdWrite(efd_idx, User(&one), 8, true), 8);
    EXPECT_EQ(Poll(), 1);
    EXPECT_EQ(Poll(), 0);
    // timerfd: every expiry is an event.
    const i32 tfd = static_cast<i32>(li::DoTimerfdCreate(1, 0x800));
    li::Itimerspec spec{0, 20'000'000, 0, 20'000'000};
    EXPECT_EQ(li::DoTimerfdSettime(static_cast<u64>(tfd), 0, User(&spec), 0), 0);
    EXPECT_EQ(Ctl(kAdd, tfd, kIn | kEdge), 0);
    EXPECT_EQ(Poll(), 0);
    g_now_tick += 2;
    EXPECT_EQ(Poll(), 1);
    EXPECT_EQ(Poll(), 0);
    g_now_tick += 2;
    EXPECT_EQ(Poll(), 1);
    EXPECT_EQ(Poll(), 0);
    EXPECT_EQ(Ctl(kDel, tfd, 0), 0);
    // inotify: poll never reported a queued event at all.
    const i32 ifd = OpenFake(10, 0);
    EXPECT_EQ(Ctl(kAdd, ifd, kIn | kEdge), 0);
    EXPECT_EQ(Poll(), 0);
    g_inotify_readable = true;
    ++g_inotify_changes;
    EXPECT_EQ(Poll(), 1);
    EXPECT_EQ(Poll(), 0);
    ++g_inotify_changes;
    EXPECT_EQ(Poll(), 1);
    EXPECT_EQ(Ctl(kMod, ifd, kIn), 0);
    EXPECT_EQ(Poll(), 1);
    EXPECT_EQ(Poll(), 1);
}

void TestSocketChanges()
{
    Begin();
    u32 mask = 0;
    FakeSocket& s = g_sockets[1];
    s.writable = true;
    const i32 sock = OpenFake(6, 1);
    EXPECT_EQ(Ctl(kAdd, sock, kIn | kOut | kRdHup | kEdge), 0);
    EXPECT_EQ(Poll(), 1);
    // Data arrives: the whole state is reported, as Linux does.
    s.readable = true;
    ++s.in_changes;
    EXPECT_EQ(Poll(&mask), 1);
    EXPECT_EQ(mask, kIn | kOut);
    EXPECT_EQ(Poll(), 0);
    // Reading it all is no news for a socket that was writable all along.
    s.readable = false;
    ++s.in_changes;
    EXPECT_EQ(Poll(), 0);
    ++s.out_changes;
    EXPECT_EQ(Poll(&mask), 1);
    EXPECT_EQ(mask, kOut);
    // The peer stops sending, then the connection goes away.
    s.readable = true;
    s.peer_done = true;
    EXPECT_EQ(Poll(&mask), 1);
    EXPECT_EQ(mask, kIn | kOut | kRdHup);
    EXPECT_EQ(Poll(), 0);
    s.hangup = true;
    EXPECT_EQ(Poll(&mask), 1);
    EXPECT_EQ(mask, kIn | kOut | kRdHup | kHup);
    EXPECT_EQ(Poll(), 0);
    // EPOLLRDHUP is reported only when asked for, and also without EPOLLET.
    EXPECT_EQ(Ctl(kMod, sock, kRdHup), 0);
    s.hangup = false;
    EXPECT_EQ(Poll(&mask), 1);
    EXPECT_EQ(mask, kRdHup);
    EXPECT_EQ(Ctl(kMod, sock, kOut), 0);
    EXPECT_EQ(Poll(&mask), 1);
    EXPECT_EQ(mask, kOut);
}

void TestFailedCopyKeepsTheEvent()
{
    for (const u32 mode : {kEdge, kOneShot})
    {
        Begin();
        const Pipe pipe = OpenPipe();
        Put(pipe, 1);
        EXPECT_EQ(Ctl(kAdd, pipe.read_fd, kIn | mode), 0);
        g_user_faults = true;
        EXPECT_EQ(Poll(), li::kEFAULT);
        g_user_faults = false;
        EXPECT_EQ(Poll(), 1);
        EXPECT_EQ(Poll(), 0);
    }
}

// A wait that finds nothing new blocks instead of returning at once.
void TestIdleWaitBlocks()
{
    Begin();
    const Pipe pipe = OpenPipe();
    EXPECT_EQ(Ctl(kAdd, pipe.write_fd, kOut | kEdge), 0);
    EXPECT_EQ(Poll(), 1);
    g_waits.clear();
    li::EpollEvent out[2] = {};
    EXPECT_EQ(li::DoEpollWait(static_cast<u64>(g_ep), User(out), 2, 1000), 0);
    EXPECT_EQ(g_waits.size(), 10u);
}

void TestRefusedFlags()
{
    Begin();
    const Pipe pipe = OpenPipe();
    EXPECT_EQ(Ctl(kAdd, pipe.read_fd, kIn | kExclusive), li::kEINVAL);
    EXPECT_EQ(Ctl(kAdd, pipe.read_fd, kIn), 0);
    EXPECT_EQ(Ctl(kMod, pipe.read_fd, kIn | kExclusive), li::kEINVAL);
}
} // namespace

int main()
{
    TestOneShot();
    TestIdleWritableIsReportedOnce();
    TestNewDataIsANewEvent();
    TestSpaceAfterAFullPipe();
    TestLookingAtDataIsNoEvent();
    TestReArming();
    TestOtherKinds();
    TestSocketChanges();
    TestFailedCopyKeepsTheEvent();
    TestIdleWaitBlocks();
    TestRefusedFlags();
    return duetos_host_test::finish_main("linux_epoll_trigger_modes");
}
