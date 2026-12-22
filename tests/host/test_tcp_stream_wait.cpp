// Covers: kernel/net/socket.cpp, kernel/net/tcp.cpp, kernel/net/tcp_segment.cpp (cpu-tcp-recv-block):
//   Blocking connect / send / recv park on the connection's own wait queue through a sequence-checked wait, so
//   - an event that lands between the non-blocking attempt and the park is never slept through,
//   - a silent peer costs one park up to the socket's timeout, not one wakeup per tick,
//   - peer FIN, peer reset, local shutdown, task kill and reuse of the TCB slot all end the wait.
//
// The scheduler is replaced by a model: `g_on_wait` runs at the exact point where the old code went to sleep and the
// new code asks the scheduler to park, i.e. inside the check-to-block window. Time only moves when the code under test
// sleeps or parks, and g_ticks_slept counts it.

#include "host_test_helper.h"
#include "net/socket.h"
#include "sched/sched.h"
#include "tcp_wire_harness.h"
#include "time/tick.h" // w2i_tick_shim: controllable TickCount()

#include <functional>

namespace
{

using namespace tcp_wire;

std::function<void()> g_on_wait; // fires once, at the first sleep or park after it was set
bool g_killed = false;
u64 g_ticks_slept = 0;
u32 g_waits = 0;

void FireOnWait()
{
    if (g_on_wait)
    {
        const std::function<void()> fn = std::move(g_on_wait);
        g_on_wait = nullptr;
        fn();
    }
}

void ResetWaitModel()
{
    g_on_wait = nullptr;
    g_killed = false;
    g_ticks_slept = 0;
    g_waits = 0;
}

} // namespace

namespace duetos::sched
{
TaskCreateResult SchedCreate(TaskEntry, void*, const char*, TaskPriority)
{
    return TaskCreateResult{false, 0};
}

void SchedSleepTicks(u64 ticks)
{
    ++g_waits;
    FireOnWait();
    g_ticks_slept += ticks;
    duetos::time::g_w2i_test_ticks += ticks;
}

WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue*, const u64* sequence, u64 observed,
                                                                         u64 ticks)
{
    ++g_waits;
    FireOnWait();
    if (g_killed)
        return WaitQueueBlockResult::Cancelled;
    if (__atomic_load_n(sequence, __ATOMIC_ACQUIRE) != observed)
        return WaitQueueBlockResult::SequenceChanged;
    g_ticks_slept += ticks;
    duetos::time::g_w2i_test_ticks += ticks;
    return WaitQueueBlockResult::TimedOut;
}
} // namespace duetos::sched

namespace
{

// Answers the SYN the host just sent to p.port with a SYN+ACK (plus `extra` flags on a following segment).
void AnswerSyn(Peer& p, u8 extra)
{
    for (size_t i = g_frames.size(); i-- > 0;)
    {
        const Seg s = Parse(g_frames[i]);
        if (!s.tcp || s.dst_port != p.port || (s.flags & (kSyn | kAck)) != kSyn)
            continue;
        p.local_port = s.src_port;
        p.host_iss = s.seq;
        p.Send(0x5000, p.host_iss + 1, kSyn | kAck, 65535, nullptr, 0);
        p.snd_nxt = 0x5001;
        if (extra != 0)
        {
            p.Send(p.snd_nxt, p.host_iss + 1, u8(kAck | extra), 65535, nullptr, 0);
            p.snd_nxt += 1;
        }
        return;
    }
}

// A connected socket; -1 on failure. The SYN+ACK arrives inside the connect wait.
i32 ConnectedSocket(Peer& p, u8 extra = 0)
{
    const i32 sock = SocketAlloc(kSocketDomainInet, kSocketTypeStream);
    if (sock < 0)
        return -1;
    g_on_wait = [&p, extra] { AnswerSyn(p, extra); };
    if (!SocketConnect(static_cast<u32>(sock), p.ip, p.port))
    {
        SocketRelease(static_cast<u32>(sock));
        return -1;
    }
    return sock;
}

void Prepare()
{
    ResetStack();
    ResetWaitModel();
    duetos::time::g_w2i_test_ticks = 1000;
}

int TestConnectWakesOnSynAck()
{
    Prepare();
    Peer p;
    p.port = 8000;
    const i32 sock = ConnectedSocket(p);
    ASSERT_TRUE(sock >= 0);
    EXPECT_EQ(g_ticks_slept, 0u);
    SocketRelease(static_cast<u32>(sock));

    // A server that answers and closes at once leaves the TCB in CLOSE_WAIT before the connector looks: that is a
    // completed handshake, not a pending one.
    Prepare();
    Peer q;
    q.port = 8001;
    const i32 closed = ConnectedSocket(q, kFin);
    EXPECT_TRUE(closed >= 0);
    if (closed >= 0)
        SocketRelease(static_cast<u32>(closed));
    return 0;
}

int TestDataInTheCheckToParkWindowIsNotSleptThrough()
{
    Prepare();
    Peer p;
    p.port = 8002;
    const i32 sock = ConnectedSocket(p);
    ASSERT_TRUE(sock >= 0);
    ResetWaitModel();
    const u8 data[5] = {'h', 'e', 'l', 'l', 'o'};
    g_on_wait = [&]
    {
        p.Send(p.snd_nxt, p.host_iss + 1, kAck, 65535, data, sizeof(data));
        p.snd_nxt += sizeof(data);
    };
    u8 buf[16] = {};
    EXPECT_EQ(SocketRecvStream(static_cast<u32>(sock), buf, sizeof(buf)), 5);
    EXPECT_TRUE(std::memcmp(buf, data, 5) == 0);
    EXPECT_EQ(g_ticks_slept, 0u);

    // FIN in the same window: orderly EOF without a tick.
    ResetWaitModel();
    g_on_wait = [&] { p.Send(p.snd_nxt, p.host_iss + 1, kAck | kFin, 65535, nullptr, 0); };
    EXPECT_EQ(SocketRecvStream(static_cast<u32>(sock), buf, sizeof(buf)), 0);
    EXPECT_EQ(g_ticks_slept, 0u);
    SocketRelease(static_cast<u32>(sock));
    return 0;
}

int TestRecvTimeoutIsOnePark()
{
    Prepare();
    Peer p;
    p.port = 8003;
    const i32 sock = ConnectedSocket(p);
    ASSERT_TRUE(sock >= 0);
    SocketSetRecvTimeout(static_cast<u32>(sock), 50);
    ResetWaitModel();
    u8 buf[16] = {};
    EXPECT_EQ(SocketRecvStream(static_cast<u32>(sock), buf, sizeof(buf)), -110);
    EXPECT_EQ(g_ticks_slept, 50u);
    EXPECT_TRUE(g_waits <= 2u);
    SocketRelease(static_cast<u32>(sock));
    return 0;
}

// SO_SNDTIMEO on a full send buffer: the park ends with the deadline, neither early nor a full park later.
int TestSendTimeoutIsOnePark()
{
    Prepare();
    Peer p;
    p.port = 8010;
    const i32 sock = ConnectedSocket(p);
    ASSERT_TRUE(sock >= 0);
    const std::vector<u8> data = Pattern(4096, 5);
    while (tcp::SendFreeBytes(SocketTcbOf(static_cast<u32>(sock))) != 0)
        ASSERT_TRUE(SocketSendStream(static_cast<u32>(sock), data.data(), 4096) > 0);
    SocketSetSendTimeout(static_cast<u32>(sock), 50);
    ResetWaitModel();
    EXPECT_EQ(SocketSendStream(static_cast<u32>(sock), data.data(), 100), -110);
    EXPECT_EQ(g_ticks_slept, 50u);
    EXPECT_TRUE(g_waits <= 2u);
    SocketRelease(static_cast<u32>(sock));
    return 0;
}

int TestResetShutdownAndKillEndTheWait()
{
    u8 buf[16] = {};
    Prepare();
    Peer p;
    p.port = 8004;
    i32 sock = ConnectedSocket(p);
    ASSERT_TRUE(sock >= 0);
    ResetWaitModel();
    g_on_wait = [&] { p.Send(p.snd_nxt, p.host_iss + 1, kRst, 0, nullptr, 0); };
    EXPECT_EQ(SocketRecvStream(static_cast<u32>(sock), buf, sizeof(buf)), -107);
    EXPECT_EQ(g_ticks_slept, 0u);
    SocketRelease(static_cast<u32>(sock));

    // The reset frees the slot and a new connection takes it (AllocSlot returns the lowest free one) before the reader
    // parks. The reader must notice, not wait on the stranger's events.
    Prepare();
    p = Peer{};
    p.port = 8005;
    sock = ConnectedSocket(p);
    ASSERT_TRUE(sock >= 0);
    ResetWaitModel();
    g_on_wait = [&]
    {
        p.Send(p.snd_nxt, p.host_iss + 1, kRst, 0, nullptr, 0);
        EXPECT_TRUE(tcp::Connect(0, kPeerIp, 9999, 0) != tcp::kInvalidTcbId);
    };
    EXPECT_EQ(SocketRecvStream(static_cast<u32>(sock), buf, sizeof(buf)), -107);
    EXPECT_EQ(g_ticks_slept, 0u);
    SocketRelease(static_cast<u32>(sock));

    Prepare();
    p = Peer{};
    p.port = 8006;
    sock = ConnectedSocket(p);
    ASSERT_TRUE(sock >= 0);
    ResetWaitModel();
    g_on_wait = [&] { SocketShutdown(static_cast<u32>(sock), 0); };
    EXPECT_EQ(SocketRecvStream(static_cast<u32>(sock), buf, sizeof(buf)), 0);
    EXPECT_EQ(g_ticks_slept, 0u);
    SocketRelease(static_cast<u32>(sock));

    // Last reference dropped by another task while a reader is parked.
    Prepare();
    p = Peer{};
    p.port = 8007;
    sock = ConnectedSocket(p);
    ASSERT_TRUE(sock >= 0);
    ResetWaitModel();
    g_on_wait = [&] { SocketRelease(static_cast<u32>(sock)); };
    EXPECT_EQ(SocketRecvStream(static_cast<u32>(sock), buf, sizeof(buf)), 0);
    EXPECT_EQ(g_ticks_slept, 0u);

    Prepare();
    p = Peer{};
    p.port = 8008;
    sock = ConnectedSocket(p);
    ASSERT_TRUE(sock >= 0);
    SocketSetRecvTimeout(static_cast<u32>(sock), 50); // bounds the run when the kill is not noticed
    ResetWaitModel();
    g_killed = true;
    EXPECT_EQ(SocketRecvStream(static_cast<u32>(sock), buf, sizeof(buf)), -4);
    SocketRelease(static_cast<u32>(sock));
    return 0;
}

int TestSendParksUntilAckMakesRoom()
{
    Prepare();
    Peer p;
    p.port = 8009;
    const i32 sock = ConnectedSocket(p);
    ASSERT_TRUE(sock >= 0);
    // Fill the send buffer: nothing is acknowledged, so the congestion window closes first.
    const std::vector<u8> data = Pattern(2 * tcp::kSndBufBytes, 5);
    u32 queued = 0;
    while (tcp::SendFreeBytes(SocketTcbOf(static_cast<u32>(sock))) != 0)
    {
        const i64 n = SocketSendStream(static_cast<u32>(sock), data.data() + queued, u32(data.size()) - queued);
        ASSERT_TRUE(n > 0);
        queued += static_cast<u32>(n);
    }
    ResetWaitModel();
    g_on_wait = [&] { p.Send(p.snd_nxt, p.host_iss + 1 + 1460, kAck, 65535, nullptr, 0); };
    EXPECT_TRUE(SocketSendStream(static_cast<u32>(sock), data.data(), 100) > 0);
    EXPECT_EQ(g_ticks_slept, 0u);

    // Same window, local shutdown(WR): the writer gets EPIPE.
    while (tcp::SendFreeBytes(SocketTcbOf(static_cast<u32>(sock))) != 0)
        ASSERT_TRUE(SocketSendStream(static_cast<u32>(sock), data.data(), 4096) > 0);
    ResetWaitModel();
    g_on_wait = [&] { SocketShutdown(static_cast<u32>(sock), 1); };
    EXPECT_EQ(SocketSendStream(static_cast<u32>(sock), data.data(), 100), -32);
    EXPECT_EQ(g_ticks_slept, 0u);
    SocketRelease(static_cast<u32>(sock));
    return 0;
}

} // namespace

int main()
{
    if (TestConnectWakesOnSynAck() != 0)
        return 1;
    if (TestDataInTheCheckToParkWindowIsNotSleptThrough() != 0)
        return 1;
    if (TestRecvTimeoutIsOnePark() != 0)
        return 1;
    if (TestSendTimeoutIsOnePark() != 0)
        return 1;
    if (TestResetShutdownAndKillEndTheWait() != 0)
        return 1;
    if (TestSendParksUntilAckMakesRoom() != 0)
        return 1;
    return ::duetos_host_test::finish_main("tcp_stream_wait");
}
