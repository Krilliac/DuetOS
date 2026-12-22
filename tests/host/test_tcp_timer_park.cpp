// The tcp-timer task parks while no connection exists, and a connection made
// while it is parked still gets its deadlines served on time. Runs the real
// task body of kernel/net/tcp_timer.cpp against a simulated clock; the segment
// layer is stubbed and only counts what the timer asks it to do.
#include "net/tcp_timer.cpp"

#include <cstdio>

using namespace duetos;
using namespace duetos::net::tcp;
namespace tcpi = duetos::net::tcp::internal;

static int g_fail = 0;
#define CHECK(c)                                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(c))                                                                                                      \
        {                                                                                                              \
            std::printf("FAIL: %s:%d %s\n", __FILE__, __LINE__, #c);                                                   \
            ++g_fail;                                                                                                  \
        }                                                                                                              \
    } while (0)

namespace
{
struct Stop
{
};
u64 g_now = 0;
u64 g_stop_at = 0;
u32 g_wakes = 0;
u32 g_sent = 0;
u64 g_sent_at = 0;
u64 g_connect_at = ~0ULL;
bool g_connect_in_scan = false; // connect between the table scan and the park

void Connect()
{
    tcpi::Tcb& t = tcpi::g_tcbs[3];
    tcpi::MarkTcbLive(t);
    t.state = State::SynSent;
    t.rto_ticks = 100;
    t.rtx_deadline = g_now + 100;
}

void Advance(u64 ticks)
{
    ++g_wakes;
    g_now += ticks;
    if (g_now >= g_stop_at)
        throw Stop{};
}

void Run(u64 ticks)
{
    g_stop_at = g_now + ticks;
    g_wakes = 0;
    try
    {
        TcpTimerEntry(nullptr);
    }
    catch (const Stop&)
    {
    }
}
} // namespace

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return {};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    if (g_connect_in_scan)
    {
        g_connect_in_scan = false;
        Connect();
    }
}
} // namespace duetos::sync

namespace duetos::sched
{
TaskCreateResult SchedCreate(TaskEntry, void*, const char*, TaskPriority)
{
    return TaskCreateResult{false, 0};
}
void SchedSleepTicks(u64 ticks)
{
    Advance(ticks);
}
u64 WaitQueueWakeAll(WaitQueue*)
{
    return 0;
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue*, const u64* seq, u64 seen,
                                                                         u64 ticks)
{
    if (*seq != seen)
        return WaitQueueBlockResult::SequenceChanged;
    if (g_connect_at < g_now + ticks)
    {
        const u64 wait = g_connect_at - g_now;
        g_connect_at = ~0ULL;
        Advance(wait);
        Connect();
        CHECK(*seq != seen); // or the real scheduler would have slept on
        return WaitQueueBlockResult::Woken;
    }
    Advance(ticks);
    return WaitQueueBlockResult::TimedOut;
}
} // namespace duetos::sched

namespace duetos::core
{
u64 RandomU64()
{
    return 1;
}
} // namespace duetos::core

namespace duetos::net::tcp
{
namespace internal
{
u32 CubicRecalcSsthresh(Tcb&, u32 cwnd)
{
    return cwnd;
}
constinit Tcb g_tcbs[kTcbCap] = {};
constinit u16 g_buckets[kTcbBuckets] = {};
constinit Stats g_stats = {};
constinit bool g_initialised = false;
constinit u64 g_isn_secret = 0;
constinit sync::SpinLock g_tcb_lock = {};
u64 NowTicks()
{
    return g_now;
}
u32 MsToTicks(u32 ms)
{
    return ms / 10;
}
bool SendSegment(Tcb&, u8, u32, u32, const u8*, u32)
{
    ++g_sent;
    g_sent_at = g_now;
    return true;
}
void DrainSendBuffer(Tcb&, u32) {}
void DropTcb(u32 idx)
{
    g_tcbs[idx].in_use = false;
}
void SackOnRto(Tcb&) {}
} // namespace internal
} // namespace duetos::net::tcp

int main()
{
    // Nothing connected for 10 s: one safety look per second, not twenty.
    Run(1000);
    CHECK(g_wakes <= 10);

    // A listener has no deadline and must not keep the task awake.
    tcpi::g_tcbs[0].in_use = true;
    tcpi::g_tcbs[0].is_listener = true;
    Run(1000);
    CHECK(g_wakes <= 10);

    // A connection made while the task is parked: its SYN is retransmitted
    // within one timer period of the deadline.
    g_connect_at = g_now + 33;
    const u64 deadline = g_connect_at + 100;
    Run(300);
    CHECK(g_sent == 1);
    CHECK(g_sent_at >= deadline && g_sent_at <= deadline + kTimerTickMs / 10);

    // It dies; the task parks again.
    tcpi::DropTcb(3);
    Run(1000);
    CHECK(g_wakes <= 11);

    // A connection made after the table scan but before the park must not be
    // slept on.
    g_sent = 0;
    g_connect_in_scan = true;
    const u64 raced = g_now + 100;
    Run(180);
    CHECK(g_sent == 1);
    CHECK(g_sent_at <= raced + kTimerTickMs / 10);

    if (g_fail == 0)
        std::printf("test_tcp_timer_park: PASS\n");
    return g_fail == 0 ? 0 : 1;
}
