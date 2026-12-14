// SPDX-License-Identifier: MIT
//
// Hosted regression test for deep-pass finding U20 (kernel/diag/heartbeat.cpp):
// the heartbeat reported the callstack profiler's default session every beat
// (`[kheartbeat] perf ...`), but nothing ever recorded into that session. The
// only live sampler, the NMI watchdog's PMU overflow, calls PerfRecord, which
// writes the separate perf_profile ring. So the summary could never fire.
//
// The fix forwards new PMU samples into the default session each beat
// (BridgePmuSamplesToProfiler over PerfSnapshotSince). The test compiles the
// real PerfRecord / PerfTotalSamples / PerfSnapshotSince bodies and the real
// bridge body verbatim (host_kernel_function) and links the real profiler.cpp.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "debug/probes.h"
#include "diag/perf_profile.h"
#include "diag/profiler.h"
#include "util/types.h"

#include <cstdlib>

// profiler.cpp's and crc32.cpp's boot self-tests reference these; they
// never run here.
namespace duetos::core
{
[[noreturn]] void Panic(const char*, const char*)
{
    std::abort();
}
} // namespace duetos::core
namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch
namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace
{
duetos::u64 g_fake_tick = 1000;
} // namespace

namespace duetos::time
{
u64 TickCount()
{
    return ++g_fake_tick;
}
} // namespace duetos::time

namespace duetos::diag
{
namespace
{
PerfSample g_ring[kPerfRingCapacity] = {};
u64 g_total = 0;
u64 g_seq[kPerfRingCapacity] = {};
} // namespace

#include "w3eg3_perf_record.inc"
#include "w3eg3_perf_total.inc"
#include "w3eg3_perf_since.inc"
} // namespace duetos::diag

namespace duetos::core
{
namespace
{
u64 g_pmu_bridge_cursor = 0;
::duetos::diag::PerfSample g_pmu_bridge_buf[::duetos::diag::profiler::kProfilerMaxSamples] = {};
#include "w3eg3_pmu_bridge.inc"
} // namespace
} // namespace duetos::core

namespace
{
namespace prof = duetos::diag::profiler;

prof::ProfilerSample g_snap[prof::kProfilerMaxSamples];

void TestBridgeFeedsDefaultSession()
{
    prof::ProfilerSession* s = prof::ProfilerDefaultSession();
    EXPECT_EQ(prof::ProfilerTotalSamples(s), 0u);

    duetos::diag::PerfRecord(0xFFFFFFFF80001000ULL);
    duetos::diag::PerfRecord(0xFFFFFFFF80002000ULL);
    duetos::diag::PerfRecord(0xFFFFFFFF80003000ULL);
    EXPECT_EQ(duetos::core::BridgePmuSamplesToProfiler(), 3u);
    EXPECT_EQ(prof::ProfilerTotalSamples(s), 3u);
    const duetos::u32 n = prof::ProfilerSnapshotSamples(s, g_snap, prof::kProfilerMaxSamples);
    EXPECT_EQ(n, 3u);
    if (n == 3u)
    {
        EXPECT_EQ(g_snap[0].frames[0], 0xFFFFFFFF80001000ULL);
        EXPECT_EQ(g_snap[2].frames[0], 0xFFFFFFFF80003000ULL);
        EXPECT_EQ(g_snap[2].depth, 1u);
    }

    // A beat with no new PMU samples forwards nothing (no double count).
    EXPECT_EQ(duetos::core::BridgePmuSamplesToProfiler(), 0u);
    EXPECT_EQ(prof::ProfilerTotalSamples(s), 3u);

    // More samples than the session ring holds: only the newest are moved.
    for (duetos::u64 i = 0; i < 300; ++i)
    {
        duetos::diag::PerfRecord(0xFFFFFFFF90000000ULL + i);
    }
    EXPECT_EQ(duetos::core::BridgePmuSamplesToProfiler(), prof::kProfilerMaxSamples);
    EXPECT_EQ(prof::ProfilerTotalSamples(s), 3u + prof::kProfilerMaxSamples);
    const duetos::u32 m = prof::ProfilerSnapshotSamples(s, g_snap, prof::kProfilerMaxSamples);
    EXPECT_EQ(m, prof::kProfilerMaxSamples);
    if (m == prof::kProfilerMaxSamples)
    {
        EXPECT_EQ(g_snap[m - 1].frames[0], 0xFFFFFFFF90000000ULL + 299u);
        EXPECT_EQ(g_snap[0].frames[0], 0xFFFFFFFF90000000ULL + (300u - prof::kProfilerMaxSamples));
    }
}

void TestSinceCursorEdges()
{
    duetos::diag::PerfSample out[4] = {};
    // A cursor ahead of the total (ring was reset) restarts from 0.
    for (duetos::u32 i = 0; i < duetos::diag::kPerfRingCapacity; ++i)
    {
        duetos::diag::g_ring[i] = duetos::diag::PerfSample{};
        duetos::diag::g_seq[i] = 0;
    }
    duetos::diag::g_total = 0;
    duetos::diag::PerfRecord(0x1111u);
    duetos::diag::PerfRecord(0x2222u);
    duetos::u64 cursor = 1000;
    EXPECT_EQ(duetos::diag::PerfSnapshotSince(&cursor, out, 4), 2u);
    EXPECT_EQ(cursor, 2u);
    EXPECT_EQ(out[0].rip, 0x1111u);
    EXPECT_EQ(out[1].rip, 0x2222u);
    // Null arguments and a zero capacity copy nothing and keep the cursor.
    EXPECT_EQ(duetos::diag::PerfSnapshotSince(nullptr, out, 4), 0u);
    EXPECT_EQ(duetos::diag::PerfSnapshotSince(&cursor, nullptr, 4), 0u);
    EXPECT_EQ(duetos::diag::PerfSnapshotSince(&cursor, out, 0), 0u);
    EXPECT_EQ(cursor, 2u);
    // A claimed-but-unwritten first-lap slot (rip 0) is skipped.
    duetos::diag::g_total = 3; // slot 2 is still zero
    EXPECT_EQ(duetos::diag::PerfSnapshotSince(&cursor, out, 4), 0u);
    EXPECT_EQ(cursor, 3u);
}
} // namespace

int main()
{
    TestBridgeFeedsDefaultSession();
    TestSinceCursorEdges();
    return duetos_host_test::finish_main("diag_pmu_bridge_g3");
}
