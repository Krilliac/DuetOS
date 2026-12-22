// Sleep gate of the interrupt-driven driver tasks (kernel/drivers/irq_poll_gate.h):
// long sleeps while interrupts arrive, no lost wake between the drain and the
// sleep, recovery within one safety timeout when an interrupt is dropped, and a
// return to long sleeps once the device interrupts again.
//
// The scheduler and klog are stubbed: a block consumes simulated ticks and may
// deliver device events, exactly where a real one would.
#include "drivers/irq_poll_gate.h"

#include <cstdio>

using namespace duetos;
namespace ip = duetos::drivers::irq_poll;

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
struct Sim
{
    ip::Gate gate{};
    u64 now = 0;
    u32 ring = 0;         // events waiting
    u32 blocks = 0;       // times the task really slept
    u64 event_at = ~0ULL; // the device posts one event at this tick
    bool drop_irq = false;
    bool cancelled = false;
    u32 sleeps = 0;
} g;

void DevicePost()
{
    ++g.ring;
    if (!g.drop_irq)
        ip::GateSignalIrq(g.gate);
}
} // namespace

namespace duetos::sched
{
u64 WaitQueueWakeAll(WaitQueue*)
{
    return 0;
}
void SchedSleepTicks(u64 t)
{
    ++g.sleeps;
    g.now += t;
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue*, const u64* seq, u64 seen,
                                                                         u64 ticks)
{
    if (g.cancelled)
        return WaitQueueBlockResult::Cancelled;
    if (*seq != seen)
        return WaitQueueBlockResult::SequenceChanged;
    ++g.blocks;
    const u64 end = g.now + ticks;
    if (g.event_at < end)
    {
        const u64 at = g.event_at;
        g.event_at = ~0ULL;
        g.now = at;
        DevicePost();
        if (*seq != seen)
            return WaitQueueBlockResult::Woken;
    }
    g.now = end;
    return WaitQueueBlockResult::TimedOut;
}
} // namespace duetos::sched

namespace duetos::core
{
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
LogLevel GetLogThreshold()
{
    return LogLevel::Error;
}
} // namespace duetos::core

namespace
{
u32 Pass(u32 max_ticks = ip::kSafetyTicks)
{
    ip::GateBeginPass(g.gate);
    const u32 n = g.ring;
    g.ring = 0;
    ip::GateSleep(g.gate, n != 0, "test", max_ticks);
    return n;
}
void Reset(bool irq)
{
    g = Sim{};
    ip::GateOpen(g.gate, irq);
}
} // namespace

int main()
{
    // Idle for 10 s: ten wakes with an interrupt, a thousand without one.
    Reset(true);
    while (g.now < 1000)
        Pass();
    CHECK(g.blocks == 10);
    CHECK(g.gate.policy.missed == 0);
    Reset(false);
    while (g.now < 1000)
        Pass();
    CHECK(g.blocks == 1000);

    // An event during the sleep is drained at the tick it arrived.
    Reset(true);
    g.event_at = 37;
    Pass();
    CHECK(g.now == 37);
    CHECK(Pass() == 1);
    CHECK(!g.gate.policy.degraded);

    // An event after the drain but before the sleep must not be slept on.
    Reset(true);
    ip::GateBeginPass(g.gate);
    DevicePost();
    ip::GateSleep(g.gate, false, "test");
    CHECK(g.now == 0 && g.blocks == 0);
    CHECK(Pass() == 1);

    // So must a stop request.
    ip::GateBeginPass(g.gate);
    ip::GateSignal(g.gate);
    const u64 before = g.now;
    ip::GateSleep(g.gate, false, "test");
    CHECK(g.now == before);

    // One dropped interrupt: found within the safety timeout, then every tick.
    Reset(true);
    g.drop_irq = true;
    g.event_at = 5;
    Pass();
    CHECK(g.now == ip::kSafetyTicks);
    CHECK(Pass() == 1);
    CHECK(g.gate.policy.missed == 1 && g.gate.policy.degraded);
    CHECK(g.now == ip::kSafetyTicks + 1);

    // While interrupts stay dead the event latency stays at one tick.
    for (u32 i = 0; i < 50; ++i)
    {
        DevicePost();
        const u64 t = g.now;
        CHECK(Pass() == 1);
        CHECK(g.now - t == 1);
    }
    CHECK(g.gate.policy.degraded);

    // Interrupts come back: long sleeps after kRestorePasses good passes.
    g.drop_irq = false;
    for (u32 i = 0; i < ip::kRestorePasses; ++i)
    {
        CHECK(g.gate.policy.degraded);
        DevicePost();
        Pass();
    }
    CHECK(!g.gate.policy.degraded && g.gate.policy.restored == 1);
    const u64 t0 = g.now;
    Pass();
    CHECK(g.now - t0 == ip::kSafetyTicks);

    // An interrupt that is only late (it lands during the drain that follows a
    // timeout) is not a lost one.
    Reset(true);
    Pass(); // times out
    ip::GateBeginPass(g.gate);
    ip::GateSignalIrq(g.gate);
    ip::GateSleep(g.gate, true, "test");
    CHECK(g.gate.policy.missed == 0 && !g.gate.policy.degraded);

    // A wake that did not come from the device proves nothing about its
    // interrupt, and is not a miss either.
    Reset(true);
    g.drop_irq = true;
    ip::GateSignal(g.gate);
    DevicePost();
    Pass();
    CHECK(g.gate.policy.missed == 0);

    // A caller with other deadlines caps the sleep; it never lengthens it.
    Reset(true);
    Pass(2);
    CHECK(g.now == 2);
    Reset(false);
    Pass(50);
    CHECK(g.now == 1);

    // A refused (cancelled) wait must not turn into a busy loop.
    Reset(true);
    g.cancelled = true;
    Pass();
    CHECK(g.sleeps == 1);

    if (g_fail == 0)
        std::printf("test_irq_poll_gate: PASS\n");
    return g_fail == 0 ? 0 : 1;
}
