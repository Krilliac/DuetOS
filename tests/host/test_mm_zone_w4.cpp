// W4-8 / W4-8b: host unit tests for:
//   1. Real extracted FreeFramesInRange from kernel/mm/frame_allocator.cpp
//      (brute-force verified over unaligned g_bitmap_frames, non-page-aligned
//      max_phys, max_phys == 0, null bitmap, and all tail-byte bit patterns).
//   2. Real kernel/mm/zone.cpp (ZoneSelfTest: DEBUG log + explicit SKIP without
//      WARN when Zone::Dma is empty, full check when populated, exact panic
//      messages on null Dma32/Normal and ceiling breaches).
//   3. Real kernel/mm/dma.cpp (DmaSelfTest: empty Zone::Dma -> SKIP with zero
//      AllocDmaCoherent attempts and zero WARNs; populated Zone::Dma -> alloc
//      and ceiling verified; fragmented Zone::Dma -> SKIP citing free count,
//      never blaming kernel image; Dma32/Normal failure or ceiling breach ->
//      PANIC with exact message).

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/zone.h"

#include <csetjmp>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#if defined(_MSC_VER)
#include <intrin.h>
static inline int __builtin_popcount(unsigned int x)
{
    return static_cast<int>(__popcnt(x));
}
#endif

using namespace duetos;
using namespace duetos::mm;

namespace duetos::sync
{
struct SpinLock
{
};
struct SpinLockRecursiveGuard
{
    explicit SpinLockRecursiveGuard(SpinLock&) {}
};
} // namespace duetos::sync

namespace
{

struct LogEntry
{
    core::LogLevel level;
    std::string subsys;
    std::string msg;
    u64 val = 0;
    bool has_val = false;
    std::string str_label;
    std::string str_val;
};

std::vector<LogEntry> g_logs;
std::string g_serial;
bool g_expect_panic = false;
std::jmp_buf g_panic_jmp;
std::string g_last_panic_msg;
u64 g_last_panic_val = 0;

// Backing bitmap for the real extracted FreeFramesInRange.
constexpr u64 kDefaultBitmapFrames = 4200; // > 4096 frames (16 MiB)
std::vector<u8> g_bitmap_storage;

// Zone single-frame allocator mock controls (used by AllocateZoneFrame).
PhysAddr g_mock_dma_frame = kNullFrame;
PhysAddr g_mock_dma32_frame = 0x0200'0000ULL;
PhysAddr g_mock_normal_frame = 0x1'0000'0000ULL;
u64 g_alloc_calls = 0;
u64 g_free_calls = 0;
u64 g_dma_alloc_attempts = 0;

// Contiguous allocator mock controls (used by AllocDmaCoherent / DmaSelfTest).
alignas(4096) u8 g_dma_buf[8192];
alignas(4096) u8 g_dma32_buf[8192];
alignas(4096) u8 g_normal_buf[8192];

PhysAddr g_mock_dma_contig_phys = 0x0040'0000ULL;
core::ErrorCode g_mock_dma_contig_err = core::ErrorCode::OutOfMemory;
PhysAddr g_mock_dma32_contig_phys = 0x0800'0000ULL;
core::ErrorCode g_mock_dma32_contig_err = core::ErrorCode::OutOfMemory;
PhysAddr g_mock_normal_contig_phys = 0x1'0000'0000ULL;
core::ErrorCode g_mock_normal_contig_err = core::ErrorCode::OutOfMemory;
u64 g_dma_contig_alloc_attempts = 0;
u64 g_dma32_contig_alloc_attempts = 0;
u64 g_normal_contig_alloc_attempts = 0;
u64 g_contig_free_calls = 0;

} // namespace

namespace duetos::mm
{
namespace
{
sync::SpinLock g_frame_lock{};
u8* g_bitmap = nullptr;
u64 g_bitmap_frames = 0;
u64 g_free_count = 0;
} // namespace

// Real production FreeFramesInRange extracted verbatim from
// kernel/mm/frame_allocator.cpp.
#include "w4_8_free_frames_in_range.inc"
} // namespace duetos::mm

namespace
{

void SetRealBitmap(u8* ptr, u64 frames, u64 total_free)
{
    duetos::mm::g_bitmap = ptr;
    duetos::mm::g_bitmap_frames = frames;
    duetos::mm::g_free_count = total_free;
}

// Configure the real frame bitmap so that exactly `dma_free` frames below
// kZoneDmaCeiling (16 MiB = 4096 frames) are free (bit=0), and frames above
// 16 MiB are free.
void ConfigureBitmapWithDmaFreeCount(u64 dma_free)
{
    constexpr u64 kDmaFrames = kZoneDmaCeiling >> kPageSizeLog2; // 4096
    const u64 n_bytes = (kDefaultBitmapFrames + 7u) >> 3;
    g_bitmap_storage.assign(static_cast<std::size_t>(n_bytes), 0xFFu); // all used

    u64 free_total = 0;
    // Mark `dma_free` frames free below 16 MiB (starting at frame 256 = 1 MiB).
    for (u64 i = 0; i < dma_free && (256u + i) < kDmaFrames; ++i)
    {
        const u64 f = 256u + i;
        g_bitmap_storage[static_cast<std::size_t>(f >> 3)] &= static_cast<u8>(~(1u << (f & 7u)));
        ++free_total;
    }
    // Mark frames [4096, kDefaultBitmapFrames) free.
    for (u64 f = kDmaFrames; f < kDefaultBitmapFrames; ++f)
    {
        g_bitmap_storage[static_cast<std::size_t>(f >> 3)] &= static_cast<u8>(~(1u << (f & 7u)));
        ++free_total;
    }
    SetRealBitmap(g_bitmap_storage.data(), kDefaultBitmapFrames, free_total);
}

void ResetHarness()
{
    g_logs.clear();
    g_serial.clear();
    g_expect_panic = false;
    g_last_panic_msg.clear();
    g_last_panic_val = 0;

    ConfigureBitmapWithDmaFreeCount(0);

    g_mock_dma_frame = kNullFrame;
    g_mock_dma32_frame = 0x0200'0000ULL;
    g_mock_normal_frame = 0x1'0000'0000ULL;
    g_alloc_calls = 0;
    g_free_calls = 0;
    g_dma_alloc_attempts = 0;

    std::memset(g_dma_buf, 0, sizeof(g_dma_buf));
    std::memset(g_dma32_buf, 0, sizeof(g_dma32_buf));
    std::memset(g_normal_buf, 0, sizeof(g_normal_buf));
    g_mock_dma_contig_phys = 0x0040'0000ULL;
    g_mock_dma_contig_err = core::ErrorCode::OutOfMemory;
    g_mock_dma32_contig_phys = 0x0800'0000ULL;
    g_mock_dma32_contig_err = core::ErrorCode::OutOfMemory;
    g_mock_normal_contig_phys = 0x1'0000'0000ULL;
    g_mock_normal_contig_err = core::ErrorCode::OutOfMemory;
    g_dma_contig_alloc_attempts = 0;
    g_dma32_contig_alloc_attempts = 0;
    g_normal_contig_alloc_attempts = 0;
    g_contig_free_calls = 0;
}

bool HasWarnLog()
{
    for (const auto& e : g_logs)
    {
        if (e.level >= core::LogLevel::Warn)
            return true;
    }
    return false;
}

// DmaSelfTest step 2 intentionally exercises AllocDmaCoherent(0, Zone::Normal),
// which logs one expected zero-byte-rejection WARN. Any other WARN (in
// particular "no in-range contiguous run" on Zone::Dma) is a regression.
u32 CountNonZeroByteWarns()
{
    u32 count = 0;
    for (const auto& e : g_logs)
    {
        if (e.level >= core::LogLevel::Warn && e.msg.find("zero-byte request rejected") == std::string::npos)
            ++count;
    }
    return count;
}

void ExpectPanic(void (*fn)(), const char* expected_substr, bool check_val, u64 expected_val)
{
    g_expect_panic = true;
    g_last_panic_msg.clear();
    g_last_panic_val = 0;
    bool panicked = false;
    if (setjmp(g_panic_jmp) == 0)
    {
        fn();
    }
    else
    {
        panicked = true;
    }
    g_expect_panic = false;
    EXPECT_TRUE(panicked);
    EXPECT_TRUE(g_last_panic_msg.find(expected_substr) != std::string::npos);
    if (check_val)
    {
        EXPECT_EQ(g_last_panic_val, expected_val);
    }
}

u64 RefFreeFramesInRange(const u8* bitmap, u64 bitmap_frames, u64 free_count, PhysAddr max_phys)
{
    if (max_phys == 0)
        return free_count;
    u64 hi = max_phys >> kPageSizeLog2;
    if (hi > bitmap_frames)
        hi = bitmap_frames;
    if (bitmap == nullptr || hi == 0)
        return 0;
    u64 cnt = 0;
    for (u64 f = 0; f < hi; ++f)
    {
        if (((bitmap[f >> 3] >> (f & 7u)) & 1u) == 0u)
            ++cnt;
    }
    return cnt;
}

} // namespace

namespace duetos::arch
{
void SerialWrite(const char* s)
{
    if (s != nullptr)
        g_serial += s;
}
void SerialWriteHex(u64 v)
{
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%016llx", static_cast<unsigned long long>(v));
    g_serial += buf;
}
} // namespace duetos::arch

namespace duetos::core
{
[[noreturn]] void Panic(const char* sub, const char* msg)
{
    g_last_panic_msg = std::string(sub ? sub : "") + ": " + (msg ? msg : "");
    if (g_expect_panic)
        std::longjmp(g_panic_jmp, 1);
    std::fprintf(stderr, "Unexpected Panic: %s\n", g_last_panic_msg.c_str());
    std::abort();
}

[[noreturn]] void PanicWithValue(const char* sub, const char* msg, u64 v)
{
    g_last_panic_msg = std::string(sub ? sub : "") + ": " + (msg ? msg : "");
    g_last_panic_val = v;
    if (g_expect_panic)
        std::longjmp(g_panic_jmp, 1);
    std::fprintf(stderr, "Unexpected PanicWithValue: %s (0x%llx)\n", g_last_panic_msg.c_str(),
                 static_cast<unsigned long long>(v));
    std::abort();
}

void Log(LogLevel lvl, const char* subsys, const char* msg, const char*, u32)
{
    g_logs.push_back(LogEntry{lvl, subsys ? subsys : "", msg ? msg : "", 0, false, "", ""});
}

void LogWithValue(LogLevel lvl, const char* subsys, const char* msg, u64 val, const char*, u32)
{
    g_logs.push_back(LogEntry{lvl, subsys ? subsys : "", msg ? msg : "", val, true, "", ""});
}

void LogWithString(LogLevel lvl, const char* subsys, const char* msg, const char* label, const char* s, const char*,
                   u32)
{
    g_logs.push_back(LogEntry{lvl, subsys ? subsys : "", msg ? msg : "", 0, false, label ? label : "", s ? s : ""});
}

void LogWith2Values(LogLevel lvl, const char* subsys, const char* msg, const char*, u64 v1, const char*, u64,
                    const char*, u32)
{
    g_logs.push_back(LogEntry{lvl, subsys ? subsys : "", msg ? msg : "", v1, true, "", ""});
}

TraceScope::TraceScope(const char*, const char*) : m_subsystem(nullptr), m_name(nullptr), m_enter_us(0), m_slot(-1) {}
TraceScope::~TraceScope()
{
    (void)m_subsystem;
    (void)m_name;
    (void)m_enter_us;
    (void)m_slot;
}
} // namespace duetos::core

namespace duetos::mm
{
core::Result<PhysAddr> AllocateFrameInRange(PhysAddr max_phys)
{
    ++g_alloc_calls;
    if (max_phys == kZoneDmaCeiling)
    {
        ++g_dma_alloc_attempts;
        if (g_mock_dma_frame == kNullFrame)
            return core::Err{core::ErrorCode::OutOfMemory};
        return g_mock_dma_frame;
    }
    if (max_phys == kZoneDma32Ceiling)
    {
        if (g_mock_dma32_frame == kNullFrame)
            return core::Err{core::ErrorCode::OutOfMemory};
        return g_mock_dma32_frame;
    }
    if (g_mock_normal_frame == kNullFrame)
        return core::Err{core::ErrorCode::OutOfMemory};
    return g_mock_normal_frame;
}

void FreeFrame(PhysAddr)
{
    ++g_free_calls;
}

core::Result<PhysAddr> AllocateContiguousFramesInRange(u64 count, PhysAddr max_phys)
{
    if (count == 0)
        return core::Err{core::ErrorCode::InvalidArgument};
    if (max_phys == kZoneDmaCeiling)
    {
        ++g_dma_contig_alloc_attempts;
        if (g_mock_dma_contig_phys == kNullFrame)
            return core::Err{g_mock_dma_contig_err};
        return g_mock_dma_contig_phys;
    }
    if (max_phys == kZoneDma32Ceiling)
    {
        ++g_dma32_contig_alloc_attempts;
        if (g_mock_dma32_contig_phys == kNullFrame)
            return core::Err{g_mock_dma32_contig_err};
        return g_mock_dma32_contig_phys;
    }
    ++g_normal_contig_alloc_attempts;
    if (g_mock_normal_contig_phys == kNullFrame)
        return core::Err{g_mock_normal_contig_err};
    return g_mock_normal_contig_phys;
}

void FreeContiguousFrames(PhysAddr, u64)
{
    ++g_contig_free_calls;
}

void* PhysToVirt(PhysAddr phys)
{
    if (phys == g_mock_dma_contig_phys && g_mock_dma_contig_phys != kNullFrame)
        return g_dma_buf;
    if (phys == g_mock_dma32_contig_phys && g_mock_dma32_contig_phys != kNullFrame)
        return g_dma32_buf;
    if (phys == g_mock_normal_contig_phys && g_mock_normal_contig_phys != kNullFrame)
        return g_normal_buf;
    std::fprintf(stderr, "Unexpected PhysToVirt(0x%llx)\n", static_cast<unsigned long long>(phys));
    std::abort();
}
} // namespace duetos::mm

namespace
{

// ---- 1) Real extracted FreeFramesInRange tests ------------------------------

void TestRealFreeFramesInRangeEdgeAndBruteForce()
{
    // Null bitmap: max_phys == 0 returns g_free_count; any non-zero ceiling returns 0.
    SetRealBitmap(nullptr, 128, 77);
    EXPECT_EQ(FreeFramesInRange(0), 77u);
    EXPECT_EQ(FreeFramesInRange(1), 0u);
    EXPECT_EQ(FreeFramesInRange(kPageSize), 0u);
    EXPECT_EQ(FreeFramesInRange(kZoneDmaCeiling), 0u);

    // Zero g_bitmap_frames with non-null bitmap.
    u8 dummy = 0x00u;
    SetRealBitmap(&dummy, 0, 55);
    EXPECT_EQ(FreeFramesInRange(0), 55u);
    EXPECT_EQ(FreeFramesInRange(kPageSize), 0u);
    EXPECT_EQ(FreeFramesInRange(kZoneDmaCeiling), 0u);

    // Exhaustive tail-mask sweep: every unaligned bitmap length 1..33 with
    // every possible 8-bit tail-byte value (0..255). Unused high bits in the
    // final byte are explicitly left 0 (which look "free" after ~byte if
    // tail_mask is broken, e.g. mutated to 0xFFu).
    for (u64 n_frames = 1; n_frames <= 33; ++n_frames)
    {
        const u64 n_bytes = (n_frames + 7u) >> 3;
        std::vector<u8> bm(static_cast<std::size_t>(n_bytes), 0xA5u);
        const u64 sentinel_free = 12345u + n_frames;
        for (u32 tail_val = 0; tail_val < 256u; ++tail_val)
        {
            bm[static_cast<std::size_t>(n_bytes - 1u)] = static_cast<u8>(tail_val);
            SetRealBitmap(bm.data(), n_frames, sentinel_free);

            // max_phys == 0 must return g_free_count verbatim.
            EXPECT_EQ(FreeFramesInRange(0), sentinel_free);

            // Non-page-aligned ceilings < 1 page must yield 0.
            EXPECT_EQ(FreeFramesInRange(1), 0u);
            EXPECT_EQ(FreeFramesInRange(kPageSize - 1u), 0u);

            // Exact & off-by-1 byte ceilings around n_frames (both below and above).
            const PhysAddr max_list[] = {
                kPageSize,
                kPageSize + 1u,
                (n_frames > 1 ? (n_frames - 1u) * kPageSize : kPageSize) - 1u,
                n_frames * kPageSize - 1u,
                n_frames * kPageSize,
                n_frames * kPageSize + 1u,
                (n_frames + 5u) * kPageSize + 777u,
            };
            for (PhysAddr mp : max_list)
            {
                const u64 got = FreeFramesInRange(mp);
                const u64 want = RefFreeFramesInRange(bm.data(), n_frames, sentinel_free, mp);
                EXPECT_EQ(got, want);
            }
        }
    }

    // Sweeping every frame boundary [0..68] across a 67-frame mixed-pattern
    // bitmap with non-page-aligned offsets (-1, 0, +1, +2047).
    {
        constexpr u64 kFrames = 67;
        u8 bm[(kFrames + 7u) >> 3] = {0x00u, 0xFFu, 0x55u, 0xAAu, 0x0Fu, 0xF0u, 0x3Cu, 0xC3u, 0x05u};
        const u64 sentinel_free = 999u;
        SetRealBitmap(bm, kFrames, sentinel_free);
        for (u64 k = 0; k <= kFrames + 4u; ++k)
        {
            const PhysAddr base = k * kPageSize;
            const PhysAddr probes[] = {
                base > 0 ? base - 1u : 0u,
                base,
                base + 1u,
                base + 2047u,
            };
            for (PhysAddr mp : probes)
            {
                EXPECT_EQ(FreeFramesInRange(mp), RefFreeFramesInRange(bm, kFrames, sentinel_free, mp));
            }
        }
    }

    // Realistic Zone::Dma ceiling boundary (16 MiB = 4096 frames).
    {
        ConfigureBitmapWithDmaFreeCount(17);
        EXPECT_EQ(FreeFramesInRange(kZoneDmaCeiling), 17u);
        EXPECT_EQ(FreeFramesInRange(kZoneDmaCeiling + 1u), 17u);
        EXPECT_EQ(FreeFramesInRange(kZoneDmaCeiling - 1u), 17u);
        EXPECT_EQ(FreeFramesInRange(kZoneDmaCeiling + kPageSize), 18u);
        EXPECT_EQ(FreeFramesInRange(0), 17u + (kDefaultBitmapFrames - 4096u));
    }
}

// ---- 2) ZoneSelfTest tests --------------------------------------------------

void TestEmptyDmaZoneReportsSkipWithoutWarn()
{
    ResetHarness();
    ConfigureBitmapWithDmaFreeCount(0);
    g_mock_dma_frame = kNullFrame;
    g_mock_dma32_frame = 0x0800'0000ULL;
    g_mock_normal_frame = 0x1'2000'0000ULL;

    const ZoneStats dma_before = ZoneStatsRead(Zone::Dma);
    const ZoneStats dma32_before = ZoneStatsRead(Zone::Dma32);
    const ZoneStats normal_before = ZoneStatsRead(Zone::Normal);
    const ZoneStats mmio_before = ZoneStatsRead(Zone::Mmio);

    ZoneSelfTest();

    // Must log free Dma frames once at DEBUG with value 0.
    u32 debug_dma_logs = 0;
    for (const auto& e : g_logs)
    {
        if (e.level == core::LogLevel::Debug && e.subsys == "mm/zone" && e.has_val && e.val == 0 &&
            e.msg.find("Zone::Dma") != std::string::npos)
        {
            ++debug_dma_logs;
        }
    }
    EXPECT_EQ(debug_dma_logs, 1u);

    // Must emit explicit SKIP citing Zone::Dma and kernel image, and ZERO WARN logs.
    EXPECT_TRUE(g_serial.find("[mm/zone] self-test SKIP (Zone::Dma:") != std::string::npos);
    EXPECT_TRUE(g_serial.find("kernel image") != std::string::npos);
    EXPECT_TRUE(g_serial.find("[mm/zone] self-test OK") != std::string::npos);
    EXPECT_FALSE(HasWarnLog());
    EXPECT_EQ(g_dma_alloc_attempts, 0u);

    // Dma was skipped; Dma32, Normal, and Mmio were all verified.
    EXPECT_EQ(ZoneStatsRead(Zone::Dma).allocs, dma_before.allocs);
    EXPECT_EQ(ZoneStatsRead(Zone::Dma).oom, dma_before.oom);
    EXPECT_EQ(ZoneStatsRead(Zone::Dma32).allocs, dma32_before.allocs + 1);
    EXPECT_EQ(ZoneStatsRead(Zone::Dma32).frees, dma32_before.frees + 1);
    EXPECT_EQ(ZoneStatsRead(Zone::Normal).allocs, normal_before.allocs + 1);
    EXPECT_EQ(ZoneStatsRead(Zone::Normal).frees, normal_before.frees + 1);
    EXPECT_EQ(ZoneStatsRead(Zone::Mmio).oom, mmio_before.oom + 1);
    EXPECT_EQ(g_free_calls, 2u);
}

void TestPopulatedDmaZoneExercisesAndVerifiesCeiling()
{
    ResetHarness();
    ConfigureBitmapWithDmaFreeCount(42);
    g_mock_dma_frame = 0x0040'0000ULL; // 4 MiB < 16 MiB
    g_mock_dma32_frame = 0x2000'0000ULL;
    g_mock_normal_frame = 0x2'0000'0000ULL;

    const ZoneStats dma_before = ZoneStatsRead(Zone::Dma);
    ZoneSelfTest();

    u32 debug_dma_logs = 0;
    for (const auto& e : g_logs)
    {
        if (e.level == core::LogLevel::Debug && e.subsys == "mm/zone" && e.has_val && e.val == 42u &&
            e.msg.find("Zone::Dma") != std::string::npos)
        {
            ++debug_dma_logs;
        }
    }
    EXPECT_EQ(debug_dma_logs, 1u);
    EXPECT_TRUE(g_serial.find("self-test SKIP") == std::string::npos);
    EXPECT_TRUE(g_serial.find("[mm/zone] self-test OK") != std::string::npos);
    EXPECT_FALSE(HasWarnLog());
    EXPECT_EQ(g_dma_alloc_attempts, 1u);
    EXPECT_EQ(ZoneStatsRead(Zone::Dma).allocs, dma_before.allocs + 1);
    EXPECT_EQ(ZoneStatsRead(Zone::Dma).frees, dma_before.frees + 1);
    EXPECT_EQ(g_free_calls, 3u);
}

void TestRequiredZonesAndCeilingsEnforced()
{
    // Dma32 returning null must PANIC with the exact null-zone message.
    ResetHarness();
    ConfigureBitmapWithDmaFreeCount(0);
    g_mock_dma32_frame = kNullFrame;
    ExpectPanic(ZoneSelfTest, "self-test: allocate returned null for available zone", true,
                static_cast<u64>(Zone::Dma32));

    // Normal returning null must PANIC with the exact null-zone message.
    ResetHarness();
    ConfigureBitmapWithDmaFreeCount(0);
    g_mock_normal_frame = kNullFrame;
    ExpectPanic(ZoneSelfTest, "self-test: allocate returned null for available zone", true,
                static_cast<u64>(Zone::Normal));

    // Dma32 returning a frame at/above 4 GiB must PANIC inside AllocateZoneFrame's KASSERT.
    ResetHarness();
    ConfigureBitmapWithDmaFreeCount(0);
    g_mock_dma32_frame = kZoneDma32Ceiling;
    ExpectPanic(ZoneSelfTest, "alloc: frame above zone ceiling", true, kZoneDma32Ceiling);

    // Populated Dma returning a frame at/above 16 MiB must PANIC inside AllocateZoneFrame's KASSERT.
    ResetHarness();
    ConfigureBitmapWithDmaFreeCount(10);
    g_mock_dma_frame = kZoneDmaCeiling;
    ExpectPanic(ZoneSelfTest, "alloc: frame above zone ceiling", true, kZoneDmaCeiling);
}

// ---- 3) DmaSelfTest tests (all three outcomes + ceiling panics) -------------

void TestDmaSelfTestEmptyDmaSkipsWithoutAllocOrWarn()
{
    ResetHarness();
    ConfigureBitmapWithDmaFreeCount(0);
    g_mock_dma_contig_phys = kNullFrame;

    DmaSelfTest();

    // Must gate on FreeFramesInRange(kZoneDmaCeiling) == 0 BEFORE calling
    // AllocDmaCoherent, so ZERO Dma alloc attempts and ZERO OOM WARNs fire.
    EXPECT_EQ(g_dma_contig_alloc_attempts, 0u);
    EXPECT_EQ(CountNonZeroByteWarns(), 0u);
    EXPECT_TRUE(g_serial.find("[mm/dma] self-test SKIP (Zone::Dma: 0 free frames <16 MiB;") != std::string::npos);
    EXPECT_TRUE(g_serial.find("kernel image covers legacy ISA DMA window") != std::string::npos);
    EXPECT_TRUE(g_serial.find("[mm/dma] self-test OK") != std::string::npos);

    // Dma32, Normal, and reuse round were all exercised and freed.
    EXPECT_EQ(g_dma32_contig_alloc_attempts, 1u);
    EXPECT_EQ(g_normal_contig_alloc_attempts, 3u);
    EXPECT_EQ(g_contig_free_calls, 4u);
}

void TestDmaSelfTestPopulatedDmaChecksAllocAndCeiling()
{
    ResetHarness();
    ConfigureBitmapWithDmaFreeCount(16);
    g_mock_dma_contig_phys = 0x0040'0000ULL;

    DmaSelfTest();

    EXPECT_EQ(g_dma_contig_alloc_attempts, 1u);
    EXPECT_EQ(g_dma32_contig_alloc_attempts, 1u);
    EXPECT_EQ(g_normal_contig_alloc_attempts, 3u);
    EXPECT_EQ(g_contig_free_calls, 5u);
    EXPECT_EQ(CountNonZeroByteWarns(), 0u);
    EXPECT_TRUE(g_serial.find("self-test SKIP") == std::string::npos);
    EXPECT_TRUE(g_serial.find("[mm/dma] self-test OK") != std::string::npos);
}

void TestDmaSelfTestFragmentedDmaSkipsWithFreeCount()
{
    ResetHarness();
    ConfigureBitmapWithDmaFreeCount(3);
    g_mock_dma_contig_phys = kNullFrame;
    g_mock_dma_contig_err = core::ErrorCode::OutOfMemory;

    DmaSelfTest();

    // With 3 free frames <16 MiB, DmaSelfTest MUST attempt the 8 KiB alloc and,
    // on OutOfMemory, emit a SKIP citing the free count — NEVER blaming the
    // kernel image.
    EXPECT_EQ(g_dma_contig_alloc_attempts, 1u);
    EXPECT_TRUE(g_serial.find("[mm/dma] self-test SKIP (Zone::Dma: no contiguous 8 KiB run;") != std::string::npos);
    EXPECT_TRUE(g_serial.find("0x0000000000000003") != std::string::npos);
    EXPECT_TRUE(g_serial.find("kernel image covers") == std::string::npos);
    EXPECT_TRUE(g_serial.find("[mm/dma] self-test OK") != std::string::npos);

    u32 frag_info_logs = 0;
    for (const auto& e : g_logs)
    {
        if (e.level == core::LogLevel::Info && e.subsys == "mm/dma" && e.has_val && e.val == 3u &&
            e.msg.find("no contiguous 8 KiB run") != std::string::npos)
        {
            ++frag_info_logs;
        }
    }
    EXPECT_EQ(frag_info_logs, 1u);
    EXPECT_EQ(g_dma32_contig_alloc_attempts, 1u);
    EXPECT_EQ(g_normal_contig_alloc_attempts, 3u);
}

void TestDmaSelfTestRequiredZonesAndCeilingsPanic()
{
    // Dma32 failure must PANIC with the required-zone failure message.
    ResetHarness();
    ConfigureBitmapWithDmaFreeCount(0);
    g_mock_dma32_contig_phys = kNullFrame;
    g_mock_dma32_contig_err = core::ErrorCode::OutOfMemory;
    ExpectPanic(DmaSelfTest, "self-test: AllocDmaCoherent failed for required zone", true,
                static_cast<u64>(core::ErrorCode::OutOfMemory));

    // Normal failure must PANIC with the required-zone failure message.
    ResetHarness();
    ConfigureBitmapWithDmaFreeCount(0);
    g_mock_normal_contig_phys = kNullFrame;
    g_mock_normal_contig_err = core::ErrorCode::OutOfMemory;
    ExpectPanic(DmaSelfTest, "self-test: AllocDmaCoherent failed for required zone", true,
                static_cast<u64>(core::ErrorCode::OutOfMemory));

    // Populated Zone::Dma non-OOM failure must PANIC (never silently SKIP).
    ResetHarness();
    ConfigureBitmapWithDmaFreeCount(8);
    g_mock_dma_contig_phys = kNullFrame;
    g_mock_dma_contig_err = core::ErrorCode::IoError;
    ExpectPanic(DmaSelfTest, "self-test: AllocDmaCoherent failed for required zone", true,
                static_cast<u64>(core::ErrorCode::IoError));

    // Populated Zone::Dma ceiling violation (end > 16 MiB) must PANIC.
    ResetHarness();
    ConfigureBitmapWithDmaFreeCount(8);
    g_mock_dma_contig_phys = kZoneDmaCeiling - kPageSize; // +8 KiB exceeds 16 MiB
    ExpectPanic(DmaSelfTest, "AllocDmaCoherent: run violates zone ceiling", true, kZoneDmaCeiling + kPageSize);

    // Zone::Dma32 ceiling violation (end > 4 GiB) must PANIC.
    ResetHarness();
    ConfigureBitmapWithDmaFreeCount(0);
    g_mock_dma32_contig_phys = kZoneDma32Ceiling - kPageSize; // +8 KiB exceeds 4 GiB
    ExpectPanic(DmaSelfTest, "AllocDmaCoherent: run violates zone ceiling", true, kZoneDma32Ceiling + kPageSize);
}

} // namespace

int main()
{
    TestRealFreeFramesInRangeEdgeAndBruteForce();
    TestEmptyDmaZoneReportsSkipWithoutWarn();
    TestPopulatedDmaZoneExercisesAndVerifiesCeiling();
    TestRequiredZonesAndCeilingsEnforced();
    TestDmaSelfTestEmptyDmaSkipsWithoutAllocOrWarn();
    TestDmaSelfTestPopulatedDmaChecksAllocAndCeiling();
    TestDmaSelfTestFragmentedDmaSkipsWithFreeCount();
    TestDmaSelfTestRequiredZonesAndCeilingsPanic();
    return duetos_host_test::finish_main("mm_zone_w4");
}
