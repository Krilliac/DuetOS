// Sockets queued inside sockets (SCM_RIGHTS), on the real syscall_socket.cpp,
// socket.cpp, pipe_pool.cpp, kobject.cpp and kfile.cpp:
//   - releasing a chain of nested sockets must not nest kernel stack frames;
//   - sockets that only in-flight messages still refer to must be collected;
//   - a normal hand-over of a socket keeps working and is never collected.

#include "host_test_helper.h"
#include "linux_socket_tu_rig.h"

using namespace linux_socket_rig;

namespace
{
constexpr u16 kStream = 1;
constexpr u16 kDgram = 2;

// Stack depth while sockets are torn down: the pool's close hook runs once per
// socket that dies, from inside its release.
uptr g_stack_low = ~uptr{0};
uptr g_stack_high = 0;
u32 g_closes = 0;

void OnSocketClose(u32, u64)
{
    const uptr here = reinterpret_cast<uptr>(__builtin_frame_address(0));
    g_stack_low = here < g_stack_low ? here : g_stack_low;
    g_stack_high = here > g_stack_high ? here : g_stack_high;
    ++g_closes;
}

// B(i+1) is queued in B(i); then everything but B(1) is closed.
void TestChainReleaseUsesBoundedStack()
{
    constexpr u32 kLinks = 55;
    i32 head[2];
    EXPECT_TRUE(Pair(kDgram, head));
    i32 tail_a = head[0];
    i32 tail_b = head[1];
    for (u32 i = 0; i < kLinks; ++i)
    {
        i32 next[2];
        if (!Pair(kDgram, next))
        {
            EXPECT_TRUE(false);
            return;
        }
        EXPECT_EQ(SendFds(tail_a, &next[1], 1), i64{1});
        Close(tail_a);
        if (tail_b != head[1])
            Close(tail_b);
        tail_a = next[0];
        tail_b = next[1];
    }
    Close(tail_a);
    Close(tail_b);
    EXPECT_EQ(LiveSockets(), kLinks + 1); // the B chain

    g_stack_low = ~uptr{0};
    g_stack_high = 0;
    g_closes = 0;
    Close(head[1]);
    EXPECT_EQ(g_closes, kLinks + 1);
    EXPECT_EQ(LiveSockets(), 0u);
    EXPECT_EQ(OfdsInUse(), 0u);
    const uptr spread = g_stack_high - g_stack_low;
    std::printf("chain of %u: stack spread %llu bytes\n", kLinks + 1, static_cast<unsigned long long>(spread));
    EXPECT_TRUE(spread < 16 * 1024);
}

void TestStreamSentToItselfIsCollected()
{
    for (u32 round = 0; round < 20; ++round)
    {
        i32 sv[2];
        const bool made = Pair(kStream, sv);
        EXPECT_TRUE(made);
        if (!made)
        {
            std::printf("socketpair failed in round %u\n", round);
            break;
        }
        EXPECT_EQ(SendFds(sv[0], &sv[1], 1), i64{1});
        Close(sv[0]);
        Close(sv[1]);
        EXPECT_EQ(LiveSockets(), 0u);
    }
    EXPECT_EQ(OfdsInUse(), 0u);
}

// Two datagram receivers, each queued in the other, plus a third hanging off.
void TestTwoSocketCycleIsCollected()
{
    i32 p[2];
    i32 q[2];
    i32 r[2];
    EXPECT_TRUE(Pair(kDgram, p) && Pair(kDgram, q) && Pair(kDgram, r));
    EXPECT_EQ(SendFds(p[0], &q[1], 1), i64{1}); // q1 in p1
    EXPECT_EQ(SendFds(q[0], &p[1], 1), i64{1}); // p1 in q1
    EXPECT_EQ(SendFds(q[0], &r[1], 1), i64{1}); // r1 in q1
    for (i32 fd : {p[0], p[1], q[0], r[0], r[1]})
        Close(fd);
    EXPECT_EQ(LiveSockets(), 3u); // q1 is still open, and it can reach p1 and r1
    Close(q[1]);
    EXPECT_EQ(LiveSockets(), 0u);
    EXPECT_EQ(OfdsInUse(), 0u);
}

// The listener is queued in the connection it has not accepted yet.
void TestListenerQueuedInItsPendingConnectionIsCollected()
{
    li::LinuxSockaddrUn sa{};
    sa.sun_family = 1;
    std::memcpy(sa.sun_path, "\0loop", 5);
    const u64 sa_len = 2 + 5;
    const i64 listener = li::DoSocket(1, kStream, 0);
    const i64 client = li::DoSocket(1, kStream, 0);
    EXPECT_TRUE(listener >= 0 && client >= 0);
    EXPECT_EQ(li::DoBind(static_cast<u64>(listener), reinterpret_cast<u64>(&sa), sa_len), i64{0});
    EXPECT_EQ(li::DoListen(static_cast<u64>(listener), 1), i64{0});
    EXPECT_EQ(li::DoConnect(static_cast<u64>(client), reinterpret_cast<u64>(&sa), sa_len), i64{0});
    const i32 lfd = static_cast<i32>(listener);
    EXPECT_EQ(SendFds(static_cast<i32>(client), &lfd, 1), i64{1});
    Close(static_cast<i32>(client));
    EXPECT_EQ(LiveSockets(), 2u); // listener and the pending connection
    Close(lfd);
    EXPECT_EQ(LiveSockets(), 0u);
    EXPECT_EQ(OfdsInUse(), 0u);
}

// Control: a socket in flight to a live receiver survives any number of other
// closes, arrives, and carries data.
void TestHandOverStillWorks()
{
    i32 carrier[2];
    i32 cargo[2];
    i32 other[2];
    EXPECT_TRUE(Pair(kStream, carrier) && Pair(kStream, cargo));
    EXPECT_EQ(SendFds(carrier[0], &cargo[1], 1), i64{1});
    Close(cargo[1]);
    EXPECT_TRUE(Pair(kStream, other));
    Close(other[0]);
    Close(other[1]);
    i32 got[4]{};
    EXPECT_EQ(RecvFds(carrier[1], got), 1);
    EXPECT_EQ(li::DoSendto(static_cast<u64>(cargo[0]), reinterpret_cast<u64>("hi"), 2, 0, 0, 0), i64{2});
    char buf[4]{};
    EXPECT_EQ(li::DoRecvfrom(static_cast<u64>(got[0]), reinterpret_cast<u64>(buf), 4, 0, 0, 0), i64{2});
    EXPECT_EQ(std::memcmp(buf, "hi", 2), 0);
    for (i32 fd : {carrier[0], carrier[1], cargo[0], got[0]})
        Close(fd);
    EXPECT_EQ(LiveSockets(), 0u);
}

// One message left unread must not make the calls of every other socket pay for
// a search through all queues.
void TestUnrelatedSocketsDoNotSearch()
{
    i32 carrier[2];
    i32 cargo[2];
    i32 other[2];
    EXPECT_TRUE(Pair(kStream, carrier) && Pair(kStream, cargo) && Pair(kStream, other));
    EXPECT_EQ(SendFds(carrier[0], &cargo[1], 1), i64{1});
    g_refcount_reads = 0;
    char buf[4]{};
    for (u32 i = 0; i < 50; ++i)
    {
        EXPECT_EQ(li::DoSendto(static_cast<u64>(other[0]), reinterpret_cast<u64>("hi"), 2, 0, 0, 0), i64{2});
        EXPECT_EQ(li::DoRecvfrom(static_cast<u64>(other[1]), reinterpret_cast<u64>(buf), 4, 0, 0, 0), i64{2});
    }
    std::printf("100 calls on other sockets: %llu queued descriptors looked at\n",
                static_cast<unsigned long long>(g_refcount_reads));
    EXPECT_EQ(g_refcount_reads.load(), u64{0});
    // Once the queue is read, the socket that was in it costs nothing either.
    i32 got[4]{};
    EXPECT_EQ(RecvFds(carrier[1], got), 1);
    g_refcount_reads = 0;
    EXPECT_EQ(li::DoSendto(static_cast<u64>(got[0]), reinterpret_cast<u64>("hi"), 2, 0, 0, 0), i64{2});
    EXPECT_EQ(g_refcount_reads.load(), u64{0});
    for (i32 fd : {carrier[0], carrier[1], cargo[0], cargo[1], other[0], other[1], got[0]})
        Close(fd);
    EXPECT_EQ(LiveSockets(), 0u);
}

// The last descriptor of a socket is closed while the send that queues it in
// itself is between its payload and its descriptors: the close sees nothing in
// flight yet, so the send has to look.
i32 g_race[2];
void TestCloseDuringTheSendIsCollected()
{
    EXPECT_TRUE(Pair(kStream, g_race));
    g_on_poll_wake = [] { Close(g_race[1]); };
    EXPECT_EQ(SendFds(g_race[0], &g_race[1], 1), i64{1});
    EXPECT_TRUE(g_on_poll_wake == nullptr);
    EXPECT_TRUE(g_fds[g_race[1]].object == nullptr);
    EXPECT_EQ(LiveSockets(), 1u);
    Close(g_race[0]);
    EXPECT_EQ(LiveSockets(), 0u);
    EXPECT_EQ(OfdsInUse(), 0u);
}

// unix(7): ETOOMANYREFS for a socket that nests other sockets too deeply. The
// innermost socket is empty; each round queues it in a new one and lets go.
void TestNestingLimit()
{
    i32 pair[2];
    EXPECT_TRUE(Pair(kDgram, pair));
    Close(pair[0]);
    i32 inner = pair[1];
    for (u32 below = 0; below <= 5; ++below)
    {
        EXPECT_TRUE(Pair(kDgram, pair));
        // `inner` has `below` sockets nested in it.
        EXPECT_EQ(SendFds(pair[0], &inner, 1), below <= 4 ? i64{1} : i64{-109});
        Close(inner);
        Close(pair[0]);
        inner = pair[1];
    }
    Close(inner);
    EXPECT_EQ(LiveSockets(), 0u);
    EXPECT_EQ(OfdsInUse(), 0u);
}
} // namespace

int main(int argc, char** argv)
{
    g_proc.pid = 7;
    net::SocketRegisterCloseHook(&OnSocketClose);
    const char only = argc > 1 ? argv[1][0] : '\0';
    if (only == '\0' || only == 'h')
        TestHandOverStillWorks();
    if (only == '\0' || only == 'u')
        TestUnrelatedSocketsDoNotSearch();
    if (only == '\0' || only == 'r')
        TestCloseDuringTheSendIsCollected();
    if (only == '\0' || only == 'c')
        TestChainReleaseUsesBoundedStack();
    if (only == '\0' || only == 'n')
        TestNestingLimit();
    if (only == '\0' || only == 'q')
        TestTwoSocketCycleIsCollected();
    if (only == '\0' || only == 'l')
        TestListenerQueuedInItsPendingConnectionIsCollected();
    if (only == '\0' || only == 's')
        TestStreamSentToItselfIsCollected();
    return ::duetos_host_test::finish_main("linux_scm_rights_lifetime");
}
