// SPDX-License-Identifier: MIT
//
// Hosted regression test for wave-3 security lane w3s-e4 (triage E, group G4:
// diagnostics rings and minidump).
//
// S2  kernel/diag/minidump.cpp: ring-3 crash dumps run with every other CPU
//     live. (a) The dump write position was one shared global (g_used), so a
//     second build moved the first build's cursor and Pad's single up-front
//     Reserve could be outrun into adjacent .bss; each Cursor now owns its
//     position. (b) The module stream read proc->dll_images[] with no lock
//     while a sibling thread's LoadLibrary rewrote it; it now copies the
//     ledger through ProcessTrySnapshotDllImagesForPanic (one try-lock) and
//     omits the list when the ledger is busy.
// S22 kernel/diag/event_trace.h + perf_profile.cpp: ring readers checked a
//     publication flag once and then copied the payload, so a slot claimed by
//     a newer lap (or rewritten mid-copy) came back as a stale or stitched
//     record. Both rings now use a per-slot sequence lock keyed by ticket.
//
// The minidump builder (constants through BuildMinidumpInto) and the perf
// ring functions are compiled verbatim from the kernel sources (span / body
// extraction in CMake); event_trace.h is the real header. Kernel services
// (page walk, current process, DLL-ledger snapshot, serial, tick) are fakes.

#include "host_test_helper.h"

#include "diag/event_trace.h"
#include "diag/minidump.h"
#include "diag/perf_profile.h"
#include "util/types.h"

#include <atomic>
#include <cstring>
#include <memory>
#include <thread>
#include <vector>

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

// ---------------------------------------------------------------------------
// Fakes for the kernel services the verbatim minidump span calls.
// ---------------------------------------------------------------------------
namespace
{
int g_snapshot_calls = 0;
bool g_snapshot_busy = false;
int g_ledger_busy_lines = 0;
} // namespace

namespace duetos::arch
{
struct TrapFrame
{
    u64 rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi;
    u64 r8, r9, r10, r11, r12, r13, r14, r15;
    u64 rip, rflags, cs, ss;
};
inline u64 ReadRflags()
{
    return 0x202;
}
void SerialWrite(const char* s)
{
    if (std::strstr(s, "DLL ledger busy") != nullptr)
        ++g_ledger_busy_lines;
}
} // namespace duetos::arch

namespace duetos::mm
{
enum class PageWalkStop : u8
{
    FourKiB,
    TwoMiB,
    OneGiB,
    NotPresentPml4,
};
struct PageWalkSnapshot
{
    u64 entry_pdpt;
    u64 entry_pd;
    u64 entry_pt;
    PageWalkStop stop;
};
// Nothing is mapped: the capture paths zero-fill and never dereference.
PageWalkSnapshot SnapshotPageWalk(u64)
{
    return PageWalkSnapshot{0, 0, 0, PageWalkStop::NotPresentPml4};
}
} // namespace duetos::mm

namespace duetos::core
{
struct PeExports
{
    const char* name;
};
inline const char* PeExportsDllName(const PeExports& e)
{
    return e.name;
}
struct DllImage
{
    u64 base_va;
    u64 size;
    PeExports exports;
    bool has_exports;
};
struct Process
{
    static constexpr u64 kDllImageCap = 96;
    DllImage dll_images[kDllImageCap];
    u64 dll_image_count;
};
Process g_proc{};
Process* CurrentProcess()
{
    return &g_proc;
}
// Production: proc/process.cpp — one SpinLockTryGuard attempt; false when
// the ledger lock is busy (here: g_snapshot_busy).
struct DllImageName
{
    char text[64];
};
bool ProcessTrySnapshotDllImagesForPanic(const Process* proc, DllImage* out, DllImageName* out_names, u64 capacity,
                                         u64* out_count)
{
    ++g_snapshot_calls;
    *out_count = 0;
    if (g_snapshot_busy)
        return false;
    const u64 n = proc->dll_image_count < capacity ? proc->dll_image_count : capacity;
    for (u64 i = 0; i < n; ++i)
    {
        out[i] = proc->dll_images[i];
        out_names[i] = DllImageName{};
        if (out[i].has_exports)
            std::strncpy(out_names[i].text, PeExportsDllName(out[i].exports), sizeof(out_names[i].text) - 1);
        out[i].exports.name = nullptr; // the module may be gone: its bytes are off limits
    }
    *out_count = n;
    return true;
}
} // namespace duetos::core

namespace duetos::diag::minidump
{
namespace
{
#include "w3s_e4_minidump_span.inc"
} // namespace duetos::diag::minidump

// ---------------------------------------------------------------------------
// Perf ring: verbatim bodies over test-owned storage.
// ---------------------------------------------------------------------------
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
[[maybe_unused]] u64 g_seq[kPerfRingCapacity] = {};
[[maybe_unused]] u64 g_perf_base = 0; // production perf_profile.cpp: PerfReset base
} // namespace
#include "w3s_e4_perf_publish_slot.inc"
#include "w3s_e4_perf_copy_slot.inc"
#include "w3s_e4_perf_record.inc"
#include "w3s_e4_perf_total.inc"
#include "w3s_e4_perf_live.inc"
#include "w3s_e4_perf_snapshot.inc"
#include "w3s_e4_perf_since.inc"
#include "w3s_e4_perf_reset.inc"
} // namespace duetos::diag

namespace
{
namespace md = duetos::diag::minidump;
namespace diag = duetos::diag;

u32 BufU32(u64 off)
{
    return static_cast<u32>(md::g_buf[off]) | (static_cast<u32>(md::g_buf[off + 1]) << 8) |
           (static_cast<u32>(md::g_buf[off + 2]) << 16) | (static_cast<u32>(md::g_buf[off + 3]) << 24);
}

u64 BufU64(u64 off)
{
    return static_cast<u64>(BufU32(off)) | (static_cast<u64>(BufU32(off + 4)) << 32);
}

md::ContextRegs SynthRegs()
{
    md::ContextRegs r{};
    r.rip = 0xFFFFFFFF80100000ULL;
    r.rsp = 0xFFFFFFFFE0001000ULL;
    r.rbp = 0xFFFFFFFFE0001008ULL;
    r.rflags = 0x202;
    r.cs = 0x08;
    r.ss = 0x10;
    return r;
}

// Directory entry 3 is the ModuleListStream; returns its RVA (0 if absent).
u32 ModuleListRva()
{
    constexpr u64 kDirectory = 32;
    constexpr u64 kModuleEntry = kDirectory + 3 * 12;
    EXPECT_EQ(BufU32(kModuleEntry), 4u); // kStreamModuleList
    return BufU32(kModuleEntry + 8);
}

// S2a: a Cursor's write position is its own. A second Cursor writing must not
// move the first one (the shared g_used let it, which is what allowed a
// racing build to outrun Pad's one up-front Reserve past g_buf).
void TestCursorPositionIsPrivate()
{
    md::Cursor a;
    a.WriteU32(0x11223344u);
    md::Cursor b;
    b.Pad(100);
    EXPECT_EQ(a.Tell(), 4u);
    EXPECT_EQ(b.Tell(), 100u);

    // Bounds: a cursor at the end of g_buf refuses further bytes.
    md::Cursor c;
    c.Pad(md::kMinidumpBufBytes - 2);
    c.Pad(4);
    EXPECT_EQ(c.Tell(), static_cast<u32>(md::kMinidumpBufBytes - 2));
    c.WriteU32(0xFFFFFFFFu);
    EXPECT_EQ(c.Tell(), static_cast<u32>(md::kMinidumpBufBytes));
    EXPECT_FALSE(c.Reserve(1));
}

// S2a, concurrency: two builds that bypass the emit claim may scramble each
// other's bytes, but each build's length is its own and nothing is written
// outside g_buf (ASan reports a global-buffer-overflow otherwise). Skipped
// under TSan: the overlapping byte stores are the deliberate race here.
void TestConcurrentBuildsStayInBounds()
{
#if defined(__SANITIZE_THREAD__)
    return;
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
    return;
#endif
#endif
    duetos::core::g_proc.dll_image_count = 0;
    g_snapshot_busy = false;
    const u64 reference = md::BuildMinidumpInto(SynthRegs(), 0xC0000005u);
    EXPECT_TRUE(reference > 0 && reference <= md::kMinidumpBufBytes);
    std::atomic<int> mismatches{0};
    auto worker = [&]()
    {
        for (int i = 0; i < 200; ++i)
        {
            if (md::BuildMinidumpInto(SynthRegs(), 0xC0000005u) != reference)
                mismatches.fetch_add(1);
        }
    };
    std::thread t1(worker);
    std::thread t2(worker);
    t1.join();
    t2.join();
    EXPECT_EQ(mismatches.load(), 0);
}

// S2b: the module stream comes from the try-lock snapshot, never from a
// direct read of proc->dll_images[].
void TestModuleListUsesLedgerSnapshot()
{
    auto& proc = duetos::core::g_proc;
    proc = duetos::core::Process{};
    proc.dll_image_count = 3;
    const char* names[3] = {"ntdll.dll", "kernel32.dll", "user32.dll"};
    for (u64 i = 0; i < 3; ++i)
    {
        proc.dll_images[i].base_va = 0x10000000ULL * (i + 1);
        proc.dll_images[i].size = 0x2000;
        proc.dll_images[i].exports.name = names[i];
        proc.dll_images[i].has_exports = true;
    }

    // Ledger busy (a LoadLibrary holds dll_image_lock): no rows are read.
    g_snapshot_calls = 0;
    g_ledger_busy_lines = 0;
    g_snapshot_busy = true;
    (void)md::BuildMinidumpInto(SynthRegs(), 0xC0000005u);
    EXPECT_EQ(g_snapshot_calls, 1);
    EXPECT_EQ(g_ledger_busy_lines, 1);
    EXPECT_EQ(BufU32(ModuleListRva()), 0u);

    // Ledger free: every row comes through, names included.
    g_snapshot_calls = 0;
    g_snapshot_busy = false;
    (void)md::BuildMinidumpInto(SynthRegs(), 0xC0000005u);
    EXPECT_EQ(g_snapshot_calls, 1);
    const u32 rva = ModuleListRva();
    EXPECT_EQ(BufU32(rva), 3u);
    constexpr u64 kModuleEntryBytes = 108;
    for (u64 i = 0; i < 3; ++i)
    {
        const u64 entry = rva + 4 + i * kModuleEntryBytes;
        EXPECT_EQ(BufU64(entry), 0x10000000ULL * (i + 1));
        EXPECT_EQ(BufU32(entry + 8), 0x2000u);
        const u32 name_rva = BufU32(entry + 20);
        const u32 name_bytes = BufU32(name_rva);
        EXPECT_EQ(name_bytes, static_cast<u32>(std::strlen(names[i]) * 2));
        EXPECT_EQ(md::g_buf[name_rva + 4], static_cast<u8>(names[i][0]));
    }
    proc.dll_image_count = 0;
}
} // namespace

namespace
{
// S22, event trace: a writer that has claimed ticket N (fetch-add on total)
// but not yet written leaves slot N % capacity holding ticket N - capacity.
// The snapshot must skip it, not return the previous lap's record as the
// newest one.
void TestEventTraceSkipsUnpublishedSlot()
{
    auto rings = std::make_unique<diag::EventTraceRingSet>();
    rings->Reset();
    for (u64 i = 0; i < diag::kEventPerCpuRingCapacity; ++i)
    {
        rings->Append(0u, i + 1, diag::kEventCustom, i, ~i);
    }
    // Model the claimed-but-unwritten writer of ticket kEventPerCpuRingCapacity.
    rings->cpus[0].total += 1;

    std::vector<diag::EventRecord> out(diag::kEventRingCapacity);
    const u32 n = rings->Snapshot(out.data(), static_cast<u32>(out.size()));
    EXPECT_EQ(n, diag::kEventPerCpuRingCapacity - 1u);
    bool stale = false;
    for (u32 i = 0; i < n; ++i)
    {
        if (out[i].arg0 == 0u)
            stale = true; // ticket 0 is a lap old: it must not be reported
        EXPECT_EQ(out[i].arg1, ~out[i].arg0);
    }
    EXPECT_FALSE(stale);
}

// S22, event trace stress: one writer wraps CPU 0's ring continuously while a
// reader snapshots; every record returned must be one whole event
// (arg1 == ~arg0, tick == arg0 + 1).
void TestEventTraceNoTornRecords()
{
    auto rings = std::make_unique<diag::EventTraceRingSet>();
    rings->Reset();
    std::atomic<bool> done{false};
    std::atomic<u64> torn{0};
    std::atomic<u64> seen{0};
    std::thread writer(
        [&]()
        {
            for (u64 i = 0; i < 400000; ++i)
                rings->Append(0u, i + 1, diag::kEventCustom, i, ~i);
            done.store(true);
        });
    std::thread reader(
        [&]()
        {
            std::vector<diag::EventRecord> out(diag::kEventPerCpuRingCapacity);
            while (!done.load())
            {
                const u32 n = rings->Snapshot(out.data(), static_cast<u32>(out.size()));
                for (u32 i = 0; i < n; ++i)
                {
                    if (out[i].arg1 != ~out[i].arg0 || out[i].tick != out[i].arg0 + 1)
                        torn.fetch_add(1);
                }
                seen.fetch_add(n);
            }
        });
    writer.join();
    reader.join();
    EXPECT_EQ(torn.load(), 0u);
    EXPECT_TRUE(rings->CpuTotalRecords(0u) == 400000u);
}

// L21b: every field of the widened (80-byte) sample is derived from the rip,
// so a torn copy that pairs one sample's rip with another sample's tick, cpu,
// pid or callers is detectable.
void PerfRecordWithTick(u64 rip)
{
    t_next_tick = ~rip;
    const u64 callers[2] = {rip ^ 0xA5A5ULL, rip ^ 0x5A5AULL};
    diag::PerfRecord(rip, static_cast<u32>(rip >> 32), static_cast<u32>(rip), callers, 2u);
}

bool PerfSampleIntact(const diag::PerfSample& s)
{
    return s.tick == ~s.rip && s.cpu_id == static_cast<u32>(s.rip >> 32) && s.pid == static_cast<u32>(s.rip) &&
           s.caller_count == 2u && s.callers[0] == (s.rip ^ 0xA5A5ULL) && s.callers[1] == (s.rip ^ 0x5A5AULL) &&
           s.callers[2] == 0u;
}

// S22, perf ring: same stale-slot shape. Both readers must skip the slot the
// claimed-but-unwritten ticket maps to.
void TestPerfSkipsUnpublishedSlot()
{
    diag::PerfReset();
    for (u64 i = 0; i < diag::kPerfRingCapacity; ++i)
        PerfRecordWithTick(i + 1);
    diag::g_total += 1; // ticket kPerfRingCapacity claimed, not written

    std::vector<diag::PerfSample> out(diag::kPerfRingCapacity);
    u64 cursor = diag::kPerfRingCapacity;
    EXPECT_EQ(diag::PerfSnapshotSince(&cursor, out.data(), static_cast<u32>(out.size())), 0u);
    EXPECT_EQ(cursor, static_cast<u64>(diag::kPerfRingCapacity) + 1u);

    const u32 n = diag::PerfSnapshot(out.data(), static_cast<u32>(out.size()));
    EXPECT_EQ(n, diag::kPerfRingCapacity - 1u);
    bool stale = false;
    for (u32 i = 0; i < n; ++i)
    {
        if (out[i].rip == 1u)
            stale = true;
        EXPECT_TRUE(PerfSampleIntact(out[i]));
    }
    EXPECT_FALSE(stale);
    if (n > 0)
    {
        EXPECT_EQ(out[0].rip, 2u);
        EXPECT_EQ(out[n - 1].rip, static_cast<u64>(diag::kPerfRingCapacity));
    }
}

// S22, perf stress: two "CPUs" record while a reader snapshots; no sample may
// pair one record's rip with another's tick, cpu, pid or callers.
void TestPerfNoTornSamples()
{
    diag::PerfReset();
    std::atomic<int> writers_left{2};
    std::atomic<u64> torn{0};
    auto writer = [&](u64 base)
    {
        for (u64 i = 0; i < 200000; ++i)
            PerfRecordWithTick(base + i);
        writers_left.fetch_sub(1);
    };
    std::thread w1(writer, 0x1000000ULL);
    std::thread w2(writer, 0x9000000ULL);
    std::thread reader(
        [&]()
        {
            std::vector<diag::PerfSample> out(diag::kPerfRingCapacity);
            u64 cursor = 0;
            while (writers_left.load() > 0)
            {
                u32 n = diag::PerfSnapshotSince(&cursor, out.data(), static_cast<u32>(out.size()));
                for (u32 i = 0; i < n; ++i)
                {
                    if (!PerfSampleIntact(out[i]))
                        torn.fetch_add(1);
                }
                n = diag::PerfSnapshot(out.data(), 256u);
                for (u32 i = 0; i < n; ++i)
                {
                    if (!PerfSampleIntact(out[i]))
                        torn.fetch_add(1);
                }
            }
        });
    w1.join();
    w2.join();
    reader.join();
    EXPECT_EQ(torn.load(), 0u);
    EXPECT_EQ(diag::PerfTotalSamples(), 400000u);
}
} // namespace

int main()
{
    TestCursorPositionIsPrivate();
    TestConcurrentBuildsStayInBounds();
    TestModuleListUsesLedgerSnapshot();
    TestEventTraceSkipsUnpublishedSlot();
    TestEventTraceNoTornRecords();
    TestPerfSkipsUnpublishedSlot();
    TestPerfNoTornSamples();
    return duetos_host_test::finish_main("diag_rings_minidump_w3s_e4");
}
