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
//
// L21b: the bridge used to hard-code cpu 0, pid 0 and a one-frame stack (the
// ring held only rip + tick). Samples now carry cpu_id, pid and up to
// kPerfMaxCallers frame-pointer callers, and the bridge forwards them through
// profiler::ProfilerIngestPerfSamples. TestBridgeCarriesAttribution pins that.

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
[[maybe_unused]] u64 g_perf_base = 0; // production perf_profile.cpp: PerfReset base
} // namespace

#include "w3eg3_perf_publish_slot.inc"
#include "w3eg3_perf_copy_slot.inc"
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

    duetos::diag::PerfRecord(0xFFFFFFFF80001000ULL, 0u, 0u, nullptr, 0u);
    duetos::diag::PerfRecord(0xFFFFFFFF80002000ULL, 0u, 0u, nullptr, 0u);
    duetos::diag::PerfRecord(0xFFFFFFFF80003000ULL, 0u, 0u, nullptr, 0u);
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
        duetos::diag::PerfRecord(0xFFFFFFFF90000000ULL + i, 0u, 0u, nullptr, 0u);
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
    duetos::diag::PerfRecord(0x1111u, 0u, 0u, nullptr, 0u);
    duetos::diag::PerfRecord(0x2222u, 0u, 0u, nullptr, 0u);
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

// L21b: a PMU sample's cpu, pid and caller chain survive the ring and the
// bridge. Two CPUs, a user pid and a kernel thread; frames = [rip, callers...]
// and depth = 1 + callers. Pre-fix the bridge recorded cpu 0 / pid 0 / depth 1.
void TestBridgeCarriesAttribution()
{
    prof::ProfilerSession* s = prof::ProfilerDefaultSession();
    EXPECT_EQ(duetos::core::BridgePmuSamplesToProfiler(), 0u); // drain
    const duetos::u64 before = prof::ProfilerTotalSamples(s);

    const duetos::u64 callers_a[2] = {0xFFFFFFFF8000A000ULL, 0xFFFFFFFF8000B000ULL};
    duetos::diag::PerfRecord(0xFFFFFFFF8000C000ULL, 3u, 77u, callers_a, 2u);
    duetos::diag::PerfRecord(0xFFFFFFFF8000D000ULL, 1u, 0u, nullptr, 0u);
    // More callers than the ring keeps: clamped to kPerfMaxCallers, and the
    // profiler frame array (kProfilerMaxFrames) holds rip + all of them.
    duetos::u64 many[duetos::diag::kPerfMaxCallers + 3];
    for (duetos::u32 i = 0; i < duetos::diag::kPerfMaxCallers + 3; ++i)
    {
        many[i] = 0xFFFFFFFF80010000ULL + i;
    }
    duetos::diag::PerfRecord(0xFFFFFFFF8000E000ULL, 0u, 9u, many, duetos::diag::kPerfMaxCallers + 3);

    // The ring itself kept every field.
    duetos::diag::PerfSample raw[3] = {};
    duetos::u64 cursor = duetos::diag::PerfTotalSamples() - 3u;
    EXPECT_EQ(duetos::diag::PerfSnapshotSince(&cursor, raw, 3u), 3u);
    EXPECT_EQ(raw[0].cpu_id, 3u);
    EXPECT_EQ(raw[0].pid, 77u);
    EXPECT_EQ(raw[0].caller_count, 2u);
    EXPECT_EQ(raw[0].callers[1], 0xFFFFFFFF8000B000ULL);
    EXPECT_EQ(raw[0].callers[2], 0u); // unused callers are zeroed
    EXPECT_EQ(raw[1].caller_count, 0u);
    EXPECT_EQ(raw[2].caller_count, duetos::diag::kPerfMaxCallers);
    EXPECT_EQ(raw[2].callers[duetos::diag::kPerfMaxCallers - 1],
              0xFFFFFFFF80010000ULL + duetos::diag::kPerfMaxCallers - 1);

    EXPECT_EQ(duetos::core::BridgePmuSamplesToProfiler(), 3u);
    EXPECT_EQ(prof::ProfilerTotalSamples(s), before + 3u);
    const duetos::u32 n = prof::ProfilerSnapshotSamples(s, g_snap, prof::kProfilerMaxSamples);
    EXPECT_TRUE(n >= 3u);
    if (n >= 3u)
    {
        const prof::ProfilerSample& a = g_snap[n - 3];
        const prof::ProfilerSample& b = g_snap[n - 2];
        const prof::ProfilerSample& c = g_snap[n - 1];
        EXPECT_EQ(a.cpu_id, 3u);
        EXPECT_EQ(a.pid, 77u);
        EXPECT_EQ(a.depth, 3u);
        EXPECT_EQ(a.frames[0], 0xFFFFFFFF8000C000ULL);
        EXPECT_EQ(a.frames[1], 0xFFFFFFFF8000A000ULL);
        EXPECT_EQ(a.frames[2], 0xFFFFFFFF8000B000ULL);
        EXPECT_EQ(b.cpu_id, 1u);
        EXPECT_EQ(b.pid, 0u);
        EXPECT_EQ(b.depth, 1u);
        EXPECT_EQ(b.frames[0], 0xFFFFFFFF8000D000ULL);
        EXPECT_EQ(c.cpu_id, 0u);
        EXPECT_EQ(c.pid, 9u);
        EXPECT_EQ(c.depth, 1u + duetos::diag::kPerfMaxCallers);
        EXPECT_EQ(c.frames[duetos::diag::kPerfMaxCallers], 0xFFFFFFFF80010000ULL + duetos::diag::kPerfMaxCallers - 1);
    }
}
} // namespace

int main()
{
    TestBridgeFeedsDefaultSession();
    TestBridgeCarriesAttribution();
    TestSinceCursorEdges();
    return duetos_host_test::finish_main("diag_pmu_bridge_g3");
}
