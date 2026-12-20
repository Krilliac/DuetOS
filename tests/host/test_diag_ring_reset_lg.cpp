// SPDX-License-Identifier: MIT
//
// Hosted regression test for the open tail of ledger item w3s-e4 (lane
// LG-minidump-panic-write): resetting a diagnostics ring while writers are
// live.
//
// EventTraceRingSet::Reset (event_trace.h; `tracer reset`, the event-trace
// driver-domain restart) and PerfReset (perf_profile.cpp; the perf domain
// restart, with the PMU NMI writer live) used to rewind the ticket counter to
// 0 and zero the per-slot sequence words. A writer that had claimed ticket T
// before the reset published 2T+2 afterwards: post-reset writers then dropped
// every record for that slot until the counter passed T again, and the reader
// of post-reset ticket T accepted the stale pre-reset record (rewound tickets
// are reused, so the sequence check matched). Tickets are now never reused: a
// reset moves a base up to the counter and only tickets >= base are visible.
//
// Also covers the two writer drop branches (slot odd = mid-write a lap away;
// slot already holding a newer ticket) and a stress run with concurrent
// resets that asserts a validated-record count, all previously untested.
//
// event_trace.h is the real header; the perf ring functions are compiled
// verbatim from kernel/diag/perf_profile.cpp over test-owned storage.

#include "host_test_helper.h"

#include "diag/event_trace.h"
#include "diag/perf_profile.h"
#include "util/types.h"

#include <atomic>
#include <memory>
#include <thread>
#include <vector>

using duetos::u32;
using duetos::u64;

namespace
{
thread_local u64 t_next_tick = 0;
} // namespace

namespace duetos::time
{
u64 TickCount()
{
    return t_next_tick;
}
} // namespace duetos::time

namespace duetos::diag
{
namespace
{
PerfSample g_ring[kPerfRingCapacity] = {};
u64 g_total = 0;
u64 g_seq[kPerfRingCapacity] = {};
[[maybe_unused]] u64 g_perf_base = 0; // fixed tree: PerfReset's base
} // namespace
#include "lgr_perf_publish_slot.inc"
#include "lgr_perf_copy_slot.inc"
#include "lgr_perf_record.inc"
#include "lgr_perf_total.inc"
#include "lgr_perf_live.inc"
#include "lgr_perf_snapshot.inc"
#include "lgr_perf_since.inc"
#include "lgr_perf_reset.inc"
} // namespace duetos::diag

namespace
{
namespace diag = duetos::diag;

constexpr u32 kCap = diag::kEventPerCpuRingCapacity;

void Append(diag::EventTraceRingSet& r, u64 marker)
{
    r.Append(0u, marker + 1u, diag::kEventCustom, marker, ~marker);
}

// A writer claimed ticket T before the reset and publishes after it. The
// post-reset snapshot must return exactly the post-reset records: never the
// late pre-reset one, and never drop a post-reset one.
void TestEventResetRacingLateWriter()
{
    auto rings = std::make_unique<diag::EventTraceRingSet>();
    rings->Clear();
    for (u64 i = 0; i < 5; ++i)
        Append(*rings, 0x100u + i);

    diag::EventTracePerCpuRing& r = rings->cpus[0];
    const u64 t = r.total++; // ticket 5 claimed (fetch-add) ...
    const u32 idx = static_cast<u32>(t % kCap);
    r.seq[idx] = diag::EventSlotSeqWriting(t); // ... and the slot CAS'd odd

    rings->Reset();

    // The late writer finishes its record and publishes it.
    r.ring[idx].tick = 6u;
    r.ring[idx].kind = diag::kEventCustom;
    r.ring[idx].arg0 = 0xDEADu;
    r.ring[idx].arg1 = ~u64{0xDEADu};
    r.seq[idx] = diag::EventSlotSeqPublished(t);

    for (u64 i = 0; i < 6; ++i)
        Append(*rings, 0x200u + i);

    EXPECT_EQ(rings->CpuTotalRecords(0u), 6u);
    EXPECT_EQ(rings->TotalRecords(), 6u);
    EXPECT_EQ(rings->LiveCount(), 6u);
    std::vector<diag::EventRecord> out(64);
    const u32 n = rings->Snapshot(out.data(), static_cast<u32>(out.size()));
    EXPECT_EQ(n, 6u);
    bool stale = false;
    bool seen[6] = {};
    for (u32 i = 0; i < n; ++i)
    {
        if (out[i].arg0 < 0x200u || out[i].arg0 > 0x205u)
        {
            stale = true;
            continue;
        }
        seen[out[i].arg0 - 0x200u] = true;
        EXPECT_EQ(out[i].arg1, ~out[i].arg0);
    }
    EXPECT_FALSE(stale);
    for (bool s : seen)
        EXPECT_TRUE(s);
}

// A reset never rewinds the ticket counter, so a seq value is never reused
// for a different record (no before/after ABA across a reset).
void TestEventResetNeverReusesTickets()
{
    auto rings = std::make_unique<diag::EventTraceRingSet>();
    rings->Clear();
    for (u64 i = 0; i < 3; ++i)
        Append(*rings, 0x10u + i);
    rings->Reset();
    EXPECT_EQ(rings->CpuTotalRecords(0u), 0u);
    EXPECT_EQ(rings->CpuLiveCount(0u), 0u);
    std::vector<diag::EventRecord> out(8);
    EXPECT_EQ(rings->Snapshot(out.data(), 8u), 0u);

    Append(*rings, 0x20u);
    const diag::EventTracePerCpuRing& r = rings->cpus[0];
    EXPECT_EQ(r.total, 4u);                              // ticket 3, not 0
    EXPECT_EQ(r.seq[0], diag::EventSlotSeqPublished(0)); // pre-reset record untouched
    EXPECT_EQ(r.seq[3], diag::EventSlotSeqPublished(3)); // new record, new ticket
    EXPECT_EQ(rings->Snapshot(out.data(), 8u), 1u);
    EXPECT_EQ(out[0].arg0, 0x20u);
}

// Writer drop branch 1: the slot is odd (another writer is mid-write into it
// a whole lap away). The record is dropped, still counted, and the slot is
// left to its writer.
void TestEventWriterDropsOddSlot()
{
    auto rings = std::make_unique<diag::EventTraceRingSet>();
    rings->Clear();
    diag::EventTracePerCpuRing& r = rings->cpus[0];
    r.total = kCap; // next ticket = kCap, slot 0
    r.seq[0] = diag::EventSlotSeqWriting(0);
    Append(*rings, 0x55u);
    EXPECT_EQ(r.total, static_cast<u64>(kCap) + 1u);
    EXPECT_EQ(r.seq[0], diag::EventSlotSeqWriting(0));
    EXPECT_EQ(r.ring[0].kind, diag::kEventNone);
    std::vector<diag::EventRecord> out(4);
    EXPECT_EQ(rings->Snapshot(out.data(), 4u), 0u);
}

// Writer drop branch 2: the slot already holds a newer ticket (this writer was
// overtaken by a whole lap). Publishing would roll the slot back a lap.
void TestEventWriterDropsWhenOvertaken()
{
    auto rings = std::make_unique<diag::EventTraceRingSet>();
    rings->Clear();
    diag::EventTracePerCpuRing& r = rings->cpus[0];
    r.seq[0] = diag::EventSlotSeqPublished(kCap); // a newer lap's record
    r.ring[0].kind = diag::kEventCustom;
    r.ring[0].arg0 = 0x77u;
    Append(*rings, 0x66u); // ticket 0
    EXPECT_EQ(r.total, 1u);
    EXPECT_EQ(r.seq[0], diag::EventSlotSeqPublished(kCap));
    EXPECT_EQ(r.ring[0].arg0, 0x77u);
}

// Stress: one writer, one resetter, one reader. Every record a snapshot
// returns is whole, and the run must actually validate records (a reader that
// returned nothing would pass the torn check vacuously). After the writers
// stop, a reset followed by K appends yields exactly those K records.
void TestEventResetStressValidated()
{
    auto rings = std::make_unique<diag::EventTraceRingSet>();
    rings->Clear();
    std::atomic<bool> done{false};
    std::atomic<u64> torn{0};
    std::atomic<u64> validated{0};
    std::thread writer(
        [&]()
        {
            for (u64 i = 0; i < 300000; ++i)
                rings->Append(0u, i + 1, diag::kEventCustom, i, ~i);
            done.store(true);
        });
    std::thread resetter(
        [&]()
        {
            while (!done.load())
            {
                rings->Reset();
                std::this_thread::yield();
            }
        });
    std::thread reader(
        [&]()
        {
            std::vector<diag::EventRecord> out(kCap);
            while (!done.load())
            {
                const u32 n = rings->Snapshot(out.data(), static_cast<u32>(out.size()));
                for (u32 i = 0; i < n; ++i)
                {
                    if (out[i].arg1 != ~out[i].arg0 || out[i].tick != out[i].arg0 + 1)
                        torn.fetch_add(1);
                    else
                        validated.fetch_add(1);
                }
            }
        });
    writer.join();
    resetter.join();
    reader.join();
    EXPECT_EQ(torn.load(), 0u);
    EXPECT_TRUE(validated.load() > 0u);

    rings->Reset();
    for (u64 i = 0; i < 100; ++i)
        Append(*rings, 0x9000u + i);
    std::vector<diag::EventRecord> out(kCap);
    const u32 n = rings->Snapshot(out.data(), static_cast<u32>(out.size()));
    EXPECT_EQ(n, 100u);
    u32 ok = 0;
    for (u32 i = 0; i < n; ++i)
        ok += (out[i].arg0 == 0x9000u + i && out[i].arg1 == ~out[i].arg0) ? 1u : 0u;
    EXPECT_EQ(ok, 100u);
}

void PerfRecordWithTick(u64 rip)
{
    t_next_tick = ~rip;
    diag::PerfRecord(rip, 0, 0, nullptr, 0);
}

// Perf ring, same race: the PMU NMI claimed ticket T before PerfReset and
// publishes after it. PerfSnapshot and a pre-reset PerfSnapshotSince cursor
// (the heartbeat bridge's) must both return exactly the post-reset samples.
void TestPerfResetRacingLateWriter()
{
    for (u64 i = 0; i < 5; ++i)
        PerfRecordWithTick(0x100u + i);
    std::vector<diag::PerfSample> out(diag::kPerfRingCapacity);
    u64 cursor = 0;
    EXPECT_EQ(diag::PerfSnapshotSince(&cursor, out.data(), static_cast<u32>(out.size())), 5u);

    const u64 t = diag::g_total++; // ticket 5 claimed ...
    const u64 idx = t % diag::kPerfRingCapacity;
    diag::g_seq[idx] = 2 * t + 1; // ... and the slot CAS'd odd

    diag::PerfReset();

    diag::g_ring[idx].rip = 0xDEADu; // the late NMI writer publishes
    diag::g_ring[idx].tick = ~u64{0xDEADu};
    diag::g_seq[idx] = 2 * t + 2;

    for (u64 i = 0; i < 6; ++i)
        PerfRecordWithTick(0x200u + i);

    EXPECT_EQ(diag::PerfTotalSamples(), 6u);
    EXPECT_EQ(diag::PerfLiveCount(), 6u);
    const u32 n = diag::PerfSnapshot(out.data(), static_cast<u32>(out.size()));
    EXPECT_EQ(n, 6u);
    for (u32 i = 0; i < n; ++i)
    {
        EXPECT_EQ(out[i].rip, 0x200u + i);
        EXPECT_EQ(out[i].tick, ~out[i].rip);
    }
    const u32 m = diag::PerfSnapshotSince(&cursor, out.data(), static_cast<u32>(out.size()));
    EXPECT_EQ(m, 6u);
    for (u32 i = 0; i < m; ++i)
        EXPECT_EQ(out[i].rip, 0x200u + i);
}

// PerfReset never rewinds the ticket counter.
void TestPerfResetNeverReusesTickets()
{
    const u64 before = diag::g_total;
    PerfRecordWithTick(0x300u);
    diag::PerfReset();
    EXPECT_EQ(diag::PerfTotalSamples(), 0u);
    EXPECT_TRUE(diag::g_total >= before + 1u);
    std::vector<diag::PerfSample> out(4);
    EXPECT_EQ(diag::PerfSnapshot(out.data(), 4u), 0u);
}
} // namespace

int main()
{
    TestEventResetRacingLateWriter();
    TestEventResetNeverReusesTickets();
    TestEventWriterDropsOddSlot();
    TestEventWriterDropsWhenOvertaken();
    TestEventResetStressValidated();
    TestPerfResetRacingLateWriter();
    TestPerfResetNeverReusesTickets();
    return duetos_host_test::finish_main("diag_ring_reset_lg");
}
