// Deep-pass triage B26 follow-up (fu-net): the non-blocking loopback stream
// arms of the real kernel/net/socket.cpp (SocketSendStreamNonblocking /
// SocketRecvStreamNonblocking) decide would-block inside the pipe pool
// (ipc::PipeTry*Kernel) and never park.
//
// Before the fix each arm probed PipeWriteReady / PipeReadReady and then made
// the blocking PipeWriteKernel / PipeReadKernel call, so a competitor that
// filled or drained the ring between the probe and the transfer parked a
// non-blocking caller. The loopback pipes here are a fake pool (net_stubs.cpp
// is built with DUETOS_NET_STUBS_EXTERNAL_PIPES): with `g_competitor` set, a
// readiness probe reports the current state and then a competing task fills
// (write probe) or drains (read probe) that ring. A blocking transfer that
// would park is counted in `g_blocking_parks`; a PipeTry* transfer returns
// kPipeErrWouldBlock there. The pool's own lock-held decision is covered by
// tests/host/test_pipe_wake_nonblock.cpp.
//
// fx-net: a blocking SocketRecvStream on a loopback pair honours the receive
// timeout. It used to park in PipeReadKernel until data or EOF, so a silent
// local listener held a browser fetch past its deadline, Stop and logout.

#include "ipc/pipe_pool.h"
#include "net/socket.h"
#include "net/stack.h"
#include "net/stream_poll.h"
#include "sched/sched.h"
#include "time/tick.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

namespace
{
using duetos::i32;
using duetos::i64;
using duetos::u32;
using duetos::u64;
using duetos::u8;

constexpr u32 kFakePipes = 32;
constexpr u32 kFakeRingCap = 16;

struct FakePipe
{
    bool live = false;
    bool writers_gone = false;
    u64 wrote = 0; // successful transfers, standing in for the pool's change tokens
    u64 read = 0;
    std::string ring;
};

FakePipe g_pipes[kFakePipes];
bool g_competitor = false;
u32 g_blocking_parks = 0;
u32 g_try_calls = 0;

FakePipe* PipeAt(u32 idx)
{
    return (idx < kFakePipes && g_pipes[idx].live) ? &g_pipes[idx] : nullptr;
}
} // namespace

// One task on a virtual clock: a sleep or a timed wait (net_stubs.cpp) passes
// its time, then runs `g_on_sleep`, which stands for what other tasks do
// meanwhile.
namespace
{
u64 g_now = 0;
void (*g_on_sleep)() = nullptr;
} // namespace

namespace duetos::time
{
u64 TickCount()
{
    return g_now;
}
} // namespace duetos::time

namespace duetos::sched
{
TaskCreateResult SchedCreate(TaskEntry, void*, const char*, TaskPriority)
{
    return TaskCreateResult{false, 0};
}
void SchedSleepTicks(u64 ticks)
{
    g_now += (ticks != 0) ? ticks : 1;
    if (g_on_sleep != nullptr)
        g_on_sleep();
}
} // namespace duetos::sched

namespace duetos::ipc
{
i32 PipeAlloc()
{
    for (u32 i = 1; i < kFakePipes; ++i)
    {
        if (!g_pipes[i].live)
        {
            g_pipes[i] = FakePipe{};
            g_pipes[i].live = true;
            return static_cast<i32>(i);
        }
    }
    return -1;
}
i64 PipeRead(u32, u64, u64)
{
    return -1;
}
i64 PipeWrite(u32, u64, u64)
{
    return -1;
}
namespace
{
i64 FakeReadKernel(u32 idx, u8* dst, u64 len, bool nonblocking)
{
    FakePipe* p = PipeAt(idx);
    if (p == nullptr || dst == nullptr || len == 0)
        return 0;
    if (nonblocking)
        ++g_try_calls;
    if (p->ring.empty())
    {
        if (nonblocking)
            return kPipeErrWouldBlock;
        ++g_blocking_parks;
        return kPipeErrInterrupted;
    }
    const u64 n = (len < p->ring.size()) ? len : p->ring.size();
    std::memcpy(dst, p->ring.data(), static_cast<std::size_t>(n));
    p->ring.erase(0, static_cast<std::size_t>(n));
    ++p->read;
    return static_cast<i64>(n);
}
i64 FakeWriteKernel(u32 idx, const u8* src, u64 len, bool nonblocking)
{
    FakePipe* p = PipeAt(idx);
    if (p == nullptr || src == nullptr || len == 0)
        return 0;
    if (nonblocking)
        ++g_try_calls;
    if (p->ring.size() >= kFakeRingCap)
    {
        if (nonblocking)
            return kPipeErrWouldBlock;
        ++g_blocking_parks;
        return kPipeErrInterrupted;
    }
    const u64 room = kFakeRingCap - p->ring.size();
    const u64 n = (len < room) ? len : room;
    p->ring.append(reinterpret_cast<const char*>(src), static_cast<std::size_t>(n));
    ++p->wrote;
    return static_cast<i64>(n);
}
} // namespace
i64 PipeReadKernel(u32 idx, u8* dst, u64 len)
{
    return FakeReadKernel(idx, dst, len, false);
}
i64 PipeWriteKernel(u32 idx, const u8* src, u64 len)
{
    return FakeWriteKernel(idx, src, len, false);
}
i64 PipeTryReadKernel(u32 idx, u8* dst, u64 len)
{
    return FakeReadKernel(idx, dst, len, true);
}
i64 PipeTryPeekKernel(u32, u64, u8*, u64)
{
    std::abort(); // nothing here uses MSG_PEEK
}
i64 PipeTryWriteKernel(u32 idx, const u8* src, u64 len)
{
    return FakeWriteKernel(idx, src, len, true);
}
void PipeReleaseRead(u32 idx)
{
    if (idx < kFakePipes)
        g_pipes[idx].live = false;
}
void PipeReleaseWrite(u32 idx)
{
    if (idx < kFakePipes)
    {
        g_pipes[idx].live = false;
        g_pipes[idx].writers_gone = true;
    }
}
// The probe sees the ring as it is; a competitor then drains it.
bool PipeReadReady(u32 idx)
{
    FakePipe* p = PipeAt(idx);
    if (p == nullptr)
        return false;
    const bool ready = !p->ring.empty();
    if (g_competitor)
        p->ring.clear();
    return ready;
}
// The probe sees free space; a competitor then fills the ring.
bool PipeWriteReady(u32 idx)
{
    FakePipe* p = PipeAt(idx);
    if (p == nullptr)
        return false;
    const bool ready = p->ring.size() < kFakeRingCap;
    if (g_competitor)
        p->ring.resize(kFakeRingCap, 'C');
    return ready;
}
void PipePollTokens(u32 idx, u64* readable, u64* writable)
{
    *readable = g_pipes[idx].wrote;
    *writable = g_pipes[idx].read;
}
bool PipeWritersGone(u32 idx)
{
    return g_pipes[idx].writers_gone;
}
} // namespace duetos::ipc

namespace
{
using namespace duetos;
using namespace duetos::net;

int g_failures = 0;

#define CHECK(cond)                                                                                                    \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                                       \
            ++g_failures;                                                                                              \
        }                                                                                                              \
    } while (0)

constexpr i64 kEAGAIN = -11;

struct Pair
{
    i32 listener = -1;
    i32 client = -1;
    i32 server = -1;
};

// A loopback-paired stream connection over two fresh fake pipes.
Pair MakePair(u16 port)
{
    Pair pr;
    pr.listener = SocketAlloc(kSocketDomainInet, kSocketTypeStream);
    pr.client = SocketAlloc(kSocketDomainInet, kSocketTypeStream);
    CHECK(pr.listener >= 0 && pr.client >= 0);
    if (pr.listener < 0 || pr.client < 0)
        return pr;
    const Ipv4Address lo{{127, 0, 0, 1}};
    CHECK(SocketBind(static_cast<u32>(pr.listener), lo, port));
    CHECK(SocketListen(static_cast<u32>(pr.listener), 1));
    CHECK(SocketConnect(static_cast<u32>(pr.client), lo, port));
    Ipv4Address peer{};
    u16 peer_port = 0;
    pr.server = SocketAcceptNonblocking(static_cast<u32>(pr.listener), &peer, &peer_port);
    CHECK(pr.server >= 0);
    return pr;
}

void ClosePair(const Pair& pr)
{
    for (const i32 idx : {pr.server, pr.client, pr.listener})
    {
        if (idx >= 0)
            SocketRelease(static_cast<u32>(idx));
    }
}

void Reset()
{
    g_competitor = false;
    g_blocking_parks = 0;
    g_try_calls = 0;
    g_now = 0;
    g_on_sleep = nullptr;
}

void TestSendNeverParks()
{
    const Pair pr = MakePair(40601);
    if (pr.server < 0)
        return;
    const u8 msg[4] = {'p', 'i', 'n', 'g'};

    // Room at the probe, filled by a competitor before the transfer: the old
    // probe-then-PipeWriteKernel parked here.
    Reset();
    g_competitor = true;
    const i64 wrote = SocketSendStreamNonblocking(static_cast<u32>(pr.client), msg, sizeof(msg));
    CHECK(g_blocking_parks == 0u);
    CHECK(wrote == static_cast<i64>(sizeof(msg)) || wrote == kEAGAIN);
    CHECK(g_try_calls >= 1u);

    // Ring full (the competitor's bytes are still queued): -EAGAIN, no park.
    Reset();
    u8 drain[64];
    while (SocketRecvStreamNonblocking(static_cast<u32>(pr.server), drain, sizeof(drain)) > 0)
    {
    }
    const u8 fill[kFakeRingCap] = {};
    CHECK(SocketSendStreamNonblocking(static_cast<u32>(pr.client), fill, sizeof(fill)) ==
          static_cast<i64>(kFakeRingCap));
    CHECK(SocketSendStreamNonblocking(static_cast<u32>(pr.client), msg, sizeof(msg)) == kEAGAIN);
    CHECK(g_blocking_parks == 0u);
    ClosePair(pr);
}

void TestRecvNeverParks()
{
    const Pair pr = MakePair(40602);
    if (pr.server < 0)
        return;
    u8 buf[16] = {};

    // Empty ring: -EAGAIN, no park.
    Reset();
    CHECK(SocketRecvStreamNonblocking(static_cast<u32>(pr.server), buf, sizeof(buf)) == kEAGAIN);
    CHECK(g_blocking_parks == 0u);

    // Data at the probe, drained by a competitor before the transfer: the old
    // probe-then-PipeReadKernel parked here.
    const u8 msg[3] = {'a', 'b', 'c'};
    CHECK(SocketSendStreamNonblocking(static_cast<u32>(pr.client), msg, sizeof(msg)) == 3);
    Reset();
    g_competitor = true;
    const i64 got = SocketRecvStreamNonblocking(static_cast<u32>(pr.server), buf, sizeof(buf));
    CHECK(g_blocking_parks == 0u);
    CHECK(got == 3 || got == kEAGAIN);

    // Both directions still carry data.
    Reset();
    const u8 back[2] = {'o', 'k'};
    CHECK(SocketSendStreamNonblocking(static_cast<u32>(pr.server), back, sizeof(back)) == 2);
    CHECK(SocketRecvStreamNonblocking(static_cast<u32>(pr.client), buf, sizeof(buf)) == 2);
    CHECK(std::memcmp(buf, back, 2) == 0);
    CHECK(g_blocking_parks == 0u);
    ClosePair(pr);
}

SocketPollState PollState(i32 idx)
{
    SocketPollState state{};
    CHECK(SocketPollStateRead(static_cast<u32>(idx), &state));
    return state;
}

// g-linux-events: each side's tokens come from its own two pipes, a waiting
// connection changes the listener's, and the peer's SHUT_WR is reported.
void TestPollStateOfAPair()
{
    const i32 idle = SocketAlloc(kSocketDomainInet, kSocketTypeStream);
    CHECK(SocketBind(static_cast<u32>(idle), Ipv4Address{{127, 0, 0, 1}}, 40605));
    CHECK(SocketListen(static_cast<u32>(idle), 1));
    const u64 before_connect = PollState(idle).in;
    const i32 caller = SocketAlloc(kSocketDomainInet, kSocketTypeStream);
    CHECK(!PollState(caller).peer_finished);
    CHECK(SocketConnect(static_cast<u32>(caller), Ipv4Address{{127, 0, 0, 1}}, 40605));
    CHECK(PollState(idle).in != before_connect);
    SocketRelease(static_cast<u32>(caller));
    SocketRelease(static_cast<u32>(idle));

    const Pair pr = MakePair(40606);
    if (pr.server < 0)
        return;
    Reset();
    const SocketPollState server = PollState(pr.server);
    const SocketPollState client = PollState(pr.client);
    CHECK(!server.peer_finished && !client.peer_finished);
    const u8 msg[2] = {'h', 'i'};
    CHECK(SocketSendStreamNonblocking(static_cast<u32>(pr.client), msg, sizeof(msg)) == 2);
    CHECK(PollState(pr.server).in != server.in && PollState(pr.server).out == server.out);
    CHECK(PollState(pr.client).in == client.in && PollState(pr.client).out == client.out);
    u8 buf[4] = {};
    CHECK(SocketRecvStreamNonblocking(static_cast<u32>(pr.server), buf, sizeof(buf)) == 2);
    CHECK(PollState(pr.client).out != client.out && PollState(pr.client).in == client.in);
    CHECK(SocketShutdown(static_cast<u32>(pr.client), 1));
    CHECK(PollState(pr.server).peer_finished && !PollState(pr.client).peer_finished);
    ClosePair(pr);
}

// DP-03: SO_RCVTIMEO bounds a loopback recv too (it parked in the blocking
// pipe read and never came back).
void TestRecvTimeoutBoundsLoopback()
{
    const Pair pr = MakePair(40603);
    if (pr.server < 0)
        return;
    u8 buf[16] = {};
    Reset();
    SocketSetRecvTimeout(static_cast<u32>(pr.server), 20);
    CHECK(SocketRecvStream(static_cast<u32>(pr.server), buf, sizeof(buf)) == -110);
    CHECK(g_blocking_parks == 0u);
    ClosePair(pr);
}

// SO_SNDTIMEO bounds a loopback send into a full ring the same way.
void TestSendTimeoutBoundsLoopback()
{
    const Pair pr = MakePair(40604);
    if (pr.server < 0)
        return;
    const u8 fill[kFakeRingCap] = {};
    CHECK(SocketSendStreamNonblocking(static_cast<u32>(pr.client), fill, sizeof(fill)) ==
          static_cast<i64>(kFakeRingCap));
    Reset();
    CHECK(SocketTimeoutOption(static_cast<u32>(pr.client), true, kSocketOptSndTimeo, 200) == 0);
    CHECK(SocketSendStream(static_cast<u32>(pr.client), fill, sizeof(fill)) == -110);
    CHECK(g_blocking_parks == 0u);
    ClosePair(pr);
}

// SO_RCVTIMEO bounds a datagram recv on an empty queue, IPv4 and IPv6, and ends
// it on time. A missing deadline check spins here until the ctest timeout.
void TestRecvTimeoutBoundsDatagram()
{
    const i32 v4 = SocketAlloc(kSocketDomainInet, kSocketTypeDgram);
    const i32 v6 = SocketAlloc(kSocketDomainInet6, kSocketTypeDgram);
    CHECK(v4 >= 0 && v6 >= 0);
    if (v4 < 0 || v6 < 0)
        return;
    u8 buf[16] = {};
    CHECK(SocketTimeoutOption(static_cast<u32>(v4), true, kSocketOptRcvTimeo, 200) == 0);
    CHECK(SocketTimeoutOption(static_cast<u32>(v6), true, kSocketOptRcvTimeo, 200) == 0);
    Reset();
    CHECK(SocketRecvDgramEx(static_cast<u32>(v4), buf, sizeof(buf), nullptr, nullptr, nullptr, nullptr, nullptr,
                            false) == -110);
    CHECK(g_now == 20);
    Reset();
    CHECK(SocketRecvDgramExV6(static_cast<u32>(v6), buf, sizeof(buf), nullptr, nullptr, nullptr, false) == -110);
    CHECK(g_now == 20);
    SocketRelease(static_cast<u32>(v4));
    SocketRelease(static_cast<u32>(v6));
}

// The setsockopt / getsockopt mapping: which direction each name sets, DWORD
// milliseconds in, ticks stored (rounded up), milliseconds back.
void TestTimeoutOptionMapping()
{
    const i32 sock = SocketAlloc(kSocketDomainInet, kSocketTypeStream);
    CHECK(sock >= 0);
    if (sock < 0)
        return;
    const u32 idx = static_cast<u32>(sock);
    CHECK(SocketTimeoutOption(idx, false, kSocketOptSndTimeo, 0) == 0);
    CHECK(SocketTimeoutOption(idx, false, kSocketOptRcvTimeo, 0) == 0);

    CHECK(SocketTimeoutOption(idx, true, kSocketOptSndTimeo, 1) == 0); // 1 ms is 1 tick, not "none"
    CHECK(SocketGetSendTimeout(idx) == 1u);
    CHECK(SocketGetRecvTimeout(idx) == 0u);
    CHECK(SocketTimeoutOption(idx, false, kSocketOptSndTimeo, 0) == 10);

    CHECK(SocketTimeoutOption(idx, true, kSocketOptRcvTimeo, 25) == 0);
    CHECK(SocketGetRecvTimeout(idx) == 3u);
    CHECK(SocketGetSendTimeout(idx) == 1u);
    CHECK(SocketTimeoutOption(idx, false, kSocketOptRcvTimeo, 0) == 30);

    CHECK(SocketTimeoutOption(idx, true, kSocketOptRcvTimeo, 0) == 0);
    CHECK(SocketGetRecvTimeout(idx) == 0u);

    // The option is a DWORD: INFINITE is "none", other large values are kept.
    CHECK(SocketTimeoutOption(idx, true, kSocketOptSndTimeo, 0xFFFFFFFFu) == 0);
    CHECK(SocketGetSendTimeout(idx) == 0u);
    CHECK(SocketTimeoutOption(idx, true, kSocketOptRcvTimeo, 0x80000001u) == 0);
    CHECK(SocketGetRecvTimeout(idx) == 214748365u);
    CHECK(SocketTimeoutOption(idx, false, kSocketOptRcvTimeo, 0) == 2147483650LL);
    // Read-back stays below the range a PE32 caller would take for -errno.
    CHECK(SocketTimeoutOption(idx, true, kSocketOptRcvTimeo, 0xFFFFFFFEu) == 0);
    CHECK(SocketTimeoutOption(idx, false, kSocketOptRcvTimeo, 0) == 0xFFFFF000LL);
    SocketRelease(idx);
}

Pair g_pair;

void TestRecvTimeoutIsHonoured()
{
    const Pair pr = MakePair(40603);
    if (pr.server < 0)
        return;
    g_pair = pr;
    const u32 client = static_cast<u32>(pr.client);
    u8 buf[16] = {};
    const auto recv = [&] { return SocketRecvStream(client, buf, sizeof(buf)); };
    SocketSetRecvTimeout(client, kStreamRecvPollTicks);

    // The peer accepted (or never will) and says nothing.
    Reset();
    CHECK(recv() == kStreamRecvTimedOut);
    CHECK(g_blocking_parks == 0u);
    CHECK(g_now >= kStreamRecvPollTicks && g_now <= kStreamRecvPollTicks + 1);

    // What a fetch does with it: Stop is noticed within one poll, and silence
    // ends the read even when nobody stops it.
    Reset();
    CHECK(StreamRecvPolled(recv, [] { return g_now >= 500; }) == kStreamRecvInterrupted);
    CHECK(g_blocking_parks == 0u);
    CHECK(g_now >= 500 && g_now <= 500 + kStreamRecvPollTicks + 1);
    Reset();
    CHECK(StreamRecvPolled(recv, [] { return false; }) == kStreamRecvTimedOut);
    CHECK(g_now >= kStreamRecvIdleTicks);

    // Data that arrives during the wait is delivered.
    Reset();
    g_on_sleep = []
    {
        const u8 late[2] = {'h', 'i'};
        if (g_now == 7)
            (void)SocketSendStreamNonblocking(static_cast<u32>(g_pair.server), late, sizeof(late));
    };
    CHECK(recv() == 2);
    CHECK(std::memcmp(buf, "hi", 2) == 0);
    CHECK(g_now == 7);

    // A local shutdown during the wait ends it as EOF.
    Reset();
    g_on_sleep = []
    {
        if (g_now == 3)
            (void)SocketShutdown(static_cast<u32>(g_pair.client), 0);
    };
    CHECK(recv() == 0);
    CHECK(g_now == 3);
    CHECK(g_blocking_parks == 0u);
    Reset();
    ClosePair(pr);

    // Without a timeout the reader still parks: no polling.
    const Pair forever = MakePair(40604);
    if (forever.server < 0)
        return;
    Reset();
    CHECK(SocketRecvStream(static_cast<u32>(forever.client), buf, sizeof(buf)) == duetos::ipc::kPipeErrInterrupted);
    CHECK(g_blocking_parks == 1u);
    CHECK(g_now == 0);
    ClosePair(forever);
}

} // namespace

int main()
{
    NetStackInit();
    TestRecvTimeoutIsHonoured();
    TestSendNeverParks();
    TestRecvNeverParks();
    TestPollStateOfAPair();
    TestRecvTimeoutBoundsLoopback();
    TestSendTimeoutBoundsLoopback();
    TestRecvTimeoutBoundsDatagram();
    TestTimeoutOptionMapping();
    if (g_failures != 0)
    {
        std::fprintf(stderr, "test_net_loopback_pipe_try: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("test_net_loopback_pipe_try: all checks passed\n");
    return 0;
}
