// test_virtio_console_mirror.cpp -- hosted test for the virtio-console klog
// mirror FIFO and drain policy (kernel/drivers/virtio/virtio_console_mirror.h,
// drivers-misc:virtio-console-klog).
//
// klog's hook pushes lines from any context; the console worker drains them
// to port 0. The policy under test:
//   a. A write that fails consumes nothing (peek/commit: no loss).
//   b. A port that is not routable yet is Idle: no failure counted, nothing
//      consumed (the multiport PORT_ADD handshake may still be pending).
//   c. Three consecutive failures return KillSwitch.
//   d. A success resets the failure counter.
//   e. One drain consumes at most kMaxChunksPerDrain * kChunkBytes bytes.
//   f. A full FIFO drops the whole line (never a partial line) and the drop
//      is reported once as "[virtcon] klog mirror dropped N lines", only at a
//      line boundary on the wire.
//   g. Four producer threads against one consumer: every line arrives whole
//      or is counted as dropped, never torn or duplicated.
//
// The header is new with this change, so this target has no pre-fix build;
// test_klog_mirror is the behavioural RED for the wiring.

#include "host_test_helper.h"

#include "drivers/virtio/virtio_console_mirror.h"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <vector>

using namespace duetos_host_test;
using duetos::u32;
using duetos::u64;
using duetos::u8;
namespace m = duetos::drivers::virtio::virtio_console_mirror;

namespace
{

struct Sink
{
    bool ok = true; // what the next write returns
    std::string out;
    u32 calls = 0;
};

bool SinkWrite(void* ctx, const char* buf, u32 len)
{
    auto* s = static_cast<Sink*>(ctx);
    ++s->calls;
    if (!s->ok)
        return false;
    s->out.append(buf, len);
    return true;
}

std::unique_ptr<m::Fifo> NewFifo()
{
    auto f = std::make_unique<m::Fifo>();
    std::memset(f.get(), 0, sizeof(m::Fifo));
    return f;
}

void Push(m::Fifo& f, const std::string& s)
{
    EXPECT_TRUE(m::TryPush(f, s.data(), static_cast<u32>(s.size())));
}

void TestFailedWriteLosesNothing()
{
    auto f = NewFifo();
    Push(*f, "[I] a : one\n");
    const u32 used = m::UsedBytes(*f);
    Sink s;
    s.ok = false;
    u32 failures = 0;
    EXPECT_TRUE(m::DrainStep(*f, true, &SinkWrite, &s, &failures) == m::DrainResult::TxFailed);
    EXPECT_EQ(m::UsedBytes(*f), used);
    EXPECT_EQ(failures, 1u);
    s.ok = true;
    EXPECT_TRUE(m::DrainStep(*f, true, &SinkWrite, &s, &failures) == m::DrainResult::Sent);
    EXPECT_TRUE(s.out == "[I] a : one\n");
    EXPECT_EQ(m::UsedBytes(*f), 0u);
    EXPECT_EQ(failures, 0u); // (d) success resets the counter
}

void TestNotReadyIsIdle()
{
    auto f = NewFifo();
    Push(*f, "[I] b : two\n");
    Sink s;
    u32 failures = 2;
    for (int i = 0; i < 10; ++i)
        EXPECT_TRUE(m::DrainStep(*f, false, &SinkWrite, &s, &failures) == m::DrainResult::Idle);
    EXPECT_EQ(failures, 2u);
    EXPECT_EQ(s.calls, 0u);
    EXPECT_EQ(m::UsedBytes(*f), 12u);
}

void TestKillSwitchAfterThreeFailures()
{
    auto f = NewFifo();
    Push(*f, "x\n");
    Sink s;
    s.ok = false;
    u32 failures = 0;
    EXPECT_TRUE(m::DrainStep(*f, true, &SinkWrite, &s, &failures) == m::DrainResult::TxFailed);
    EXPECT_TRUE(m::DrainStep(*f, true, &SinkWrite, &s, &failures) == m::DrainResult::TxFailed);
    EXPECT_TRUE(m::DrainStep(*f, true, &SinkWrite, &s, &failures) == m::DrainResult::KillSwitch);
    EXPECT_EQ(m::UsedBytes(*f), 2u);
}

void TestDrainBudget()
{
    auto f = NewFifo();
    const std::string line(99, 'z');
    const std::string rec = line + "\n"; // 100 bytes
    for (int i = 0; i < 40; ++i)         // 4000 bytes queued
        Push(*f, rec);
    Sink s;
    u32 failures = 0;
    EXPECT_TRUE(m::DrainStep(*f, true, &SinkWrite, &s, &failures) == m::DrainResult::Sent);
    EXPECT_EQ(static_cast<u32>(s.out.size()), m::kMaxChunksPerDrain * m::kChunkBytes);
    EXPECT_EQ(s.calls, m::kMaxChunksPerDrain);
    EXPECT_EQ(m::UsedBytes(*f), 4000u - m::kMaxChunksPerDrain * m::kChunkBytes);
    while (m::UsedBytes(*f) != 0u)
        (void)m::DrainStep(*f, true, &SinkWrite, &s, &failures);
    EXPECT_EQ(static_cast<u32>(s.out.size()), 4000u);
}

void TestFullFifoDropsWholeLineAndReportsOnce()
{
    auto f = NewFifo();
    const std::string big(m::kFifoBytes - 10u, 'q');
    Push(*f, big);
    const std::string rec = "[W] full : this line does not fit\n";
    EXPECT_FALSE(m::TryPush(*f, rec.data(), static_cast<u32>(rec.size())));
    EXPECT_FALSE(m::TryPush(*f, rec.data(), static_cast<u32>(rec.size())));
    EXPECT_EQ(m::UsedBytes(*f), m::kFifoBytes - 10u); // nothing partial was queued
    EXPECT_EQ(f->dropped_lines, 2ull);

    Sink s;
    u32 failures = 0;
    EXPECT_TRUE(m::DrainStep(*f, true, &SinkWrite, &s, &failures) == m::DrainResult::Sent);
    EXPECT_TRUE(s.out.rfind("[virtcon] klog mirror dropped 2 lines\n", 0) == 0);
    // Reported once: the next drain does not repeat the notice.
    const size_t before = s.out.size();
    while (m::UsedBytes(*f) != 0u)
        (void)m::DrainStep(*f, true, &SinkWrite, &s, &failures);
    EXPECT_TRUE(s.out.find("[virtcon]", before) == std::string::npos);

    // A failed notice write is retried, not lost.
    auto g = NewFifo();
    Push(*g, std::string(m::kFifoBytes, 'r'));
    EXPECT_FALSE(m::TryPush(*g, "x\n", 2u));
    Sink bad;
    bad.ok = false;
    EXPECT_TRUE(m::DrainStep(*g, true, &SinkWrite, &bad, &failures) == m::DrainResult::TxFailed);
    Sink good;
    failures = 0;
    EXPECT_TRUE(m::DrainStep(*g, true, &SinkWrite, &good, &failures) == m::DrainResult::Sent);
    EXPECT_TRUE(good.out.rfind("[virtcon] klog mirror dropped 1 lines\n", 0) == 0);
}

void TestProducersNeverTear()
{
    auto f = NewFifo();
    constexpr int kProducers = 4;
    constexpr int kLines = 20000;
    std::atomic<int> done{0};
    std::vector<std::thread> producers;
    for (int p = 0; p < kProducers; ++p)
    {
        producers.emplace_back(
            [&, p]
            {
                char line[32];
                for (int i = 0; i < kLines; ++i)
                {
                    const int n = std::snprintf(line, sizeof(line), "P%d-%06d\n", p, i);
                    (void)m::TryPush(*f, line, static_cast<u32>(n));
                }
                done.fetch_add(1);
            });
    }
    Sink s;
    u32 failures = 0;
    while (done.load() != kProducers || m::UsedBytes(*f) != 0u)
        (void)m::DrainStep(*f, true, &SinkWrite, &s, &failures);
    for (auto& t : producers)
        t.join();
    while (m::UsedBytes(*f) != 0u)
        (void)m::DrainStep(*f, true, &SinkWrite, &s, &failures);

    // Strip drop notices, then every remaining line must be "P<d>-<6 digits>",
    // each (producer, index) at most once and in order per producer.
    u64 delivered = 0;
    int last[kProducers];
    for (int& v : last)
        v = -1;
    bool well_formed = true;
    size_t pos = 0;
    while (pos < s.out.size())
    {
        const size_t nl = s.out.find('\n', pos);
        if (nl == std::string::npos)
        {
            well_formed = false;
            break;
        }
        const std::string ln = s.out.substr(pos, nl - pos);
        pos = nl + 1;
        if (ln.rfind("[virtcon] klog mirror dropped ", 0) == 0)
            continue;
        int p = -1;
        int i = -1;
        if (ln.size() != 9u || std::sscanf(ln.c_str(), "P%d-%d", &p, &i) != 2 || p < 0 || p >= kProducers ||
            i <= last[p])
        {
            well_formed = false;
            break;
        }
        last[p] = i;
        ++delivered;
    }
    EXPECT_TRUE(well_formed);
    EXPECT_EQ(delivered + f->dropped_lines, static_cast<u64>(kProducers) * kLines);
}

} // namespace

int main()
{
    TestFailedWriteLosesNothing();
    TestNotReadyIsIdle();
    TestKillSwitchAfterThreeFailures();
    TestDrainBudget();
    TestFullFifoDropsWholeLineAndReportsOnce();
    TestProducersNeverTear();
    return finish_main("virtio_console_mirror");
}
