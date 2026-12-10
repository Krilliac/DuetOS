// Flood coverage for the klog persistence queue policy (CI flake
// "[klog-persist] pending queue full", 2 of 22 x86 smoke rows).
//
// The kernel line sink calls klog_pending::Submit for every Info+ line. These
// tests drive the exact freestanding policy + ring with the volumes measured
// in the CI smoke logs: up to ~813 sink lines between persistence install and
// the end of the boot self-tests, with the reaper-race self-test bursting
// 32 SchedCreate + 32 SchedExitTerminal + 32 reaped lines inside ~0.6 s.
// Before the fix the ring held 256 records and was drained only by the 1 Hz
// UI ticker, so a stalled consumer lost lines; this file fails there.

#include "host_test_helper.h"

#include "log/klog_pending_ring.h"
#include "log/klog_persist_policy.h"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace
{

using duetos::u32;
using duetos::u64;
namespace kp = duetos::core::klog_pending;

constexpr char kRepeatPrefix[] = "[klog-persist] previous line repeated ";

struct Harness
{
    std::unique_ptr<kp::Ring> ring{new kp::Ring{}};
    kp::ProducerState state{};

    Harness() { kp::Initialize(ring.get()); }
};

kp::SubmitResult SubmitText(Harness& h, u32 area_bits, const std::string& text)
{
    return kp::Submit(h.ring.get(), &h.state, area_bits, text.data(), static_cast<u32>(text.size()));
}

// Returns the repeat count if `record` is a repeat summary, 0 otherwise.
u64 RepeatCountOf(const kp::Record& record)
{
    constexpr u32 kPrefixLen = sizeof(kRepeatPrefix) - 1;
    if (record.length < kPrefixLen || std::memcmp(record.bytes, kRepeatPrefix, kPrefixLen) != 0)
    {
        return 0;
    }
    u64 value = 0;
    for (u32 i = kPrefixLen; i < record.length && record.bytes[i] >= '0' && record.bytes[i] <= '9'; ++i)
    {
        value = value * 10U + static_cast<u64>(record.bytes[i] - '0');
    }
    return value;
}

struct DrainTally
{
    u64 records = 0; // verbatim (non-summary) records
    u64 repeats = 0; // lines represented by repeat summaries
};

DrainTally DrainAll(Harness& h)
{
    DrainTally tally{};
    (void)kp::FlushRepeatSummary(h.ring.get(), &h.state);
    kp::Record record{};
    while (kp::Dequeue(h.ring.get(), &record))
    {
        const u64 repeats = RepeatCountOf(record);
        if (repeats != 0)
        {
            tally.repeats += repeats;
        }
        else
        {
            ++tally.records;
        }
    }
    return tally;
}

std::string Numbered(const char* stem, u32 n)
{
    char buf[96];
    std::snprintf(buf, sizeof(buf), "[I] %s val=0x%x (%u)\n", stem, n, n);
    return buf;
}

// 1. A full boot's worth of distinct sink lines with the consumer stalled the
//    whole time (worst case: neither the UI ticker nor the drain worker gets a
//    CPU) must not lose a line.
void TestStalledConsumerAbsorbsWholeBoot()
{
    constexpr u32 kBootSinkLinesBudget = 832; // measured max 813, rounded up
    Harness h;
    u32 dropped = 0;
    for (u32 i = 0; i < kBootSinkLinesBudget; ++i)
    {
        if (SubmitText(h, 1U << (i % 30U), Numbered("boot/selftest : distinct line", i)) == kp::SubmitResult::Dropped)
        {
            ++dropped;
        }
    }
    EXPECT_EQ(dropped, 0u);
    EXPECT_EQ(h.state.dropped_lines, 0ull);
    u64 reported = 0;
    EXPECT_EQ(kp::TakeNewDrops(&h.state, &reported), 0ull);
    const DrainTally tally = DrainAll(h);
    EXPECT_EQ(tally.records, static_cast<u64>(kBootSinkLinesBudget));
}

// 2. Replay of the reaper-race burst on top of a backlog. The only consumer is
//    the doorbell-driven worker, modelled with a poll lag of 48 submissions
//    (~0.2 s at the measured 241 lines/s, ten times the 20 ms poll period).
void TestReaperBurstWakesDrainWorker()
{
    Harness h;
    u64 submitted = 0;
    u64 drained_records = 0;
    u64 drained_repeats = 0;
    bool doorbell_seen = false;
    u32 lag = 0;
    bool pending_wake = false;
    auto submit = [&](u32 area, const std::string& text)
    {
        ++submitted;
        EXPECT_TRUE(SubmitText(h, area, text) != kp::SubmitResult::Dropped);
        if (!pending_wake && kp::TakeDrainRequest(&h.state))
        {
            doorbell_seen = true;
            pending_wake = true;
            lag = 0;
        }
        if (pending_wake && ++lag >= 48)
        {
            const DrainTally t = DrainAll(h);
            drained_records += t.records;
            drained_repeats += t.repeats;
            pending_wake = false;
        }
    };
    constexpr u32 kSched = 1U << 3; // LogArea::Sched bit position 3
    constexpr u32 kBoot = 1U << 1;
    // Backlog from earlier self-tests that the stalled UI ticker never drained.
    for (u32 i = 0; i < 560; ++i)
    {
        submit(kBoot, Numbered("boot : earlier self-test line", i));
    }
    // 32-task churn, twice (create, exit, reap), interleaved like the log.
    u32 next_tid = 0x4f;
    for (u32 round = 0; round < 2; ++round)
    {
        for (u32 wave = 0; wave < 4; ++wave)
        {
            for (u32 i = 0; i < 8; ++i)
            {
                submit(kSched, "[I] sched : SchedCreate: kernel task   name=\"reaper-race-w\"\n");
            }
            for (u32 i = 0; i < 8; ++i)
            {
                submit(kSched, "[I] sched : SchedExitTerminal: task entering termination path\n");
            }
            for (u32 i = 0; i < 8; ++i)
            {
                submit(kSched, Numbered("sched/reaper : reaped task id", next_tid++));
            }
        }
    }
    EXPECT_TRUE(doorbell_seen);
    const DrainTally tail = DrainAll(h);
    drained_records += tail.records;
    drained_repeats += tail.repeats;
    EXPECT_EQ(h.state.dropped_lines, 0ull);
    EXPECT_EQ(drained_records + drained_repeats, submitted);
    // Identical create/exit runs coalesce: 2 rounds x 4 waves x 2 runs.
    EXPECT_EQ(drained_repeats, static_cast<u64>(2 * 4 * 2 * 7));
}

// 3. Coalescing: identical lines fold into one record + one count; the same
//    text in another area or a different text is never folded.
void TestIdenticalLinesCoalesce()
{
    Harness h;
    const std::string line = "[I] sched : SchedExitTerminal: task entering termination path\n";
    EXPECT_TRUE(SubmitText(h, 1U << 3, line) == kp::SubmitResult::Enqueued);
    for (u32 i = 0; i < 999; ++i)
    {
        EXPECT_TRUE(SubmitText(h, 1U << 3, line) == kp::SubmitResult::Coalesced);
    }
    EXPECT_TRUE(SubmitText(h, 1U << 4, line) == kp::SubmitResult::Enqueued); // other area
    EXPECT_TRUE(SubmitText(h, 1U << 4, line + "x") == kp::SubmitResult::Enqueued);

    kp::Record record{};
    EXPECT_TRUE(kp::Dequeue(h.ring.get(), &record));
    EXPECT_EQ(record.area_bits, 1u << 3);
    EXPECT_EQ(RepeatCountOf(record), 0ull);
    EXPECT_TRUE(kp::Dequeue(h.ring.get(), &record));
    EXPECT_EQ(record.area_bits, 1u << 3); // summary routed to the run's area
    EXPECT_EQ(RepeatCountOf(record), 999ull);
    EXPECT_TRUE(std::string(record.bytes, record.length).find("pending queue full") == std::string::npos);
    EXPECT_TRUE(kp::Dequeue(h.ring.get(), &record));
    EXPECT_EQ(record.area_bits, 1u << 4);
    EXPECT_TRUE(kp::Dequeue(h.ring.get(), &record));
    EXPECT_FALSE(kp::Dequeue(h.ring.get(), &record));

    // An open run is reported by the consumer flush, then counts restart.
    Harness g;
    for (u32 i = 0; i < 5; ++i)
    {
        (void)SubmitText(g, 1U, line);
    }
    DrainTally t = DrainAll(g);
    EXPECT_EQ(t.records, 1ull);
    EXPECT_EQ(t.repeats, 4ull);
    for (u32 i = 0; i < 3; ++i)
    {
        EXPECT_TRUE(SubmitText(g, 1U, line) == kp::SubmitResult::Coalesced);
    }
    t = DrainAll(g);
    EXPECT_EQ(t.records, 0ull);
    EXPECT_EQ(t.repeats, 3ull);

    // Saturating the 15-bit count restarts the run without losing a line.
    Harness s;
    const u64 n = kp::kRepeatCountMax + 10U;
    for (u64 i = 0; i < n; ++i)
    {
        (void)SubmitText(s, 1U, line);
    }
    t = DrainAll(s);
    EXPECT_EQ(t.records + t.repeats, n);
    EXPECT_EQ(t.records, 2ull);
}

// 4. Overflow is reported only when it is genuinely lossy, with an exact count.
void TestOverflowCountsOnlyGenuineLoss()
{
    Harness h;
    for (u32 i = 0; i < 20000; ++i)
    {
        (void)SubmitText(h, 1U, "[I] same line over and over\n");
    }
    u64 reported = 0;
    EXPECT_EQ(kp::TakeNewDrops(&h.state, &reported), 0ull); // coalesced, not lost

    Harness o;
    const u32 extra = 100;
    u32 dropped_results = 0;
    for (u32 i = 0; i < kp::kCapacity + extra; ++i)
    {
        if (SubmitText(o, 1U, Numbered("distinct", i)) == kp::SubmitResult::Dropped)
        {
            ++dropped_results;
        }
    }
    EXPECT_EQ(dropped_results, extra);
    EXPECT_TRUE(kp::TakeDrainRequest(&o.state));
    u64 seen = 0;
    EXPECT_EQ(kp::TakeNewDrops(&o.state, &seen), static_cast<u64>(extra));
    EXPECT_EQ(kp::TakeNewDrops(&o.state, &seen), 0ull); // one report per loss
    EXPECT_EQ(DrainAll(o).records, static_cast<u64>(kp::kCapacity));
}

// 5. Concurrent producers + consumer: every submitted line is either drained
//    verbatim, folded into exactly one repeat count, or counted as dropped.
// 5. A line given up after the bounded claim loop (producer contention; the
// ring has room) is loss reported as contention, never as "queue full".
void TestContentionIsNotReportedAsFull()
{
    Harness h;
    // A stale slot sequence ahead of the claim position: every claim attempt
    // takes the positive-difference retry branch (the same synthetic setup as
    // test_klog_pending_ring's contended case).
    h.ring->slots[0].sequence = 1;
    EXPECT_TRUE(kp::TryEnqueue(h.ring.get(), 1U, "x", 1) == kp::EnqueueStatus::Contended);
    EXPECT_TRUE(SubmitText(h, 1U, "[I] contended line\n") == kp::SubmitResult::Dropped);
    u64 full_seen = 0;
    u64 contention_seen = 0;
    EXPECT_EQ(kp::TakeNewDrops(&h.state, &full_seen), 0ull);
    EXPECT_EQ(kp::TakeNewContentionDrops(&h.state, &contention_seen), 1ull);
    EXPECT_EQ(kp::TakeNewContentionDrops(&h.state, &contention_seen), 0ull); // one report per loss
    EXPECT_TRUE(kp::TakeDrainRequest(&h.state));

    // A genuinely full ring is reported as full, not as contention.
    Harness f;
    for (u32 i = 0; i < kp::kCapacity; ++i)
    {
        EXPECT_TRUE(SubmitText(f, 1U, Numbered("fill", i)) == kp::SubmitResult::Enqueued);
    }
    EXPECT_TRUE(kp::TryEnqueue(f.ring.get(), 1U, "x", 1) == kp::EnqueueStatus::Full);
    EXPECT_TRUE(SubmitText(f, 1U, "one too many") == kp::SubmitResult::Dropped);
    full_seen = 0;
    contention_seen = 0;
    EXPECT_EQ(kp::TakeNewDrops(&f.state, &full_seen), 1ull);
    EXPECT_EQ(kp::TakeNewContentionDrops(&f.state, &contention_seen), 0ull);
    EXPECT_TRUE(kp::TryEnqueue(f.ring.get(), 1U, nullptr, 1) == kp::EnqueueStatus::Invalid);
}

void TestConcurrentConservation()
{
    constexpr u32 kProducers = 4;
    constexpr u32 kRunsPerProducer = 600;
    Harness h;
    std::atomic<bool> producers_done{false};
    std::atomic<u64> submitted{0};
    std::vector<u64> per_area_records(32, 0);
    std::vector<u64> per_area_repeats(32, 0);
    std::thread consumer(
        [&]()
        {
            kp::Record record{};
            auto take = [&]()
            {
                bool any = false;
                while (kp::Dequeue(h.ring.get(), &record))
                {
                    any = true;
                    const u32 index = kp::AreaIndex(record.area_bits);
                    const u64 repeats = RepeatCountOf(record);
                    if (repeats != 0)
                    {
                        per_area_repeats[index] += repeats;
                    }
                    else
                    {
                        ++per_area_records[index];
                    }
                }
                return any;
            };
            while (!producers_done.load(std::memory_order_acquire))
            {
                (void)kp::TakeDrainRequest(&h.state);
                if (!take())
                {
                    std::this_thread::yield();
                }
            }
            (void)kp::FlushRepeatSummary(h.ring.get(), &h.state);
            (void)take();
        });
    std::vector<std::thread> producers;
    for (u32 p = 0; p < kProducers; ++p)
    {
        producers.emplace_back(
            [&, p]()
            {
                const u32 area = 1U << (p + 1U);
                for (u32 run = 0; run < kRunsPerProducer; ++run)
                {
                    const std::string text = Numbered("producer run", run % 7U);
                    const u32 length = 1U + (run % 5U);
                    for (u32 i = 0; i < length; ++i)
                    {
                        (void)SubmitText(h, area, text);
                        submitted.fetch_add(1, std::memory_order_relaxed);
                    }
                }
            });
    }
    for (auto& t : producers)
    {
        t.join();
    }
    producers_done.store(true, std::memory_order_release);
    consumer.join();

    u64 total = 0;
    for (u32 i = 0; i < 32; ++i)
    {
        total += per_area_records[i] + per_area_repeats[i];
    }
    const u64 lost = h.state.dropped_lines + h.state.contended_lines;
    EXPECT_EQ(total + lost, submitted.load());
    if (lost == 0)
    {
        for (u32 p = 0; p < kProducers; ++p)
        {
            const u32 index = p + 1U;
            u64 expected = 0;
            for (u32 run = 0; run < kRunsPerProducer; ++run)
            {
                expected += 1U + (run % 5U);
            }
            EXPECT_EQ(per_area_records[index] + per_area_repeats[index], expected);
        }
    }
}

} // namespace

int main()
{
    TestStalledConsumerAbsorbsWholeBoot();
    TestReaperBurstWakesDrainWorker();
    TestIdenticalLinesCoalesce();
    TestOverflowCountsOnlyGenuineLoss();
    TestContentionIsNotReportedAsFull();
    TestConcurrentConservation();
    return duetos_host_test::finish_main("klog_persist_flood");
}
