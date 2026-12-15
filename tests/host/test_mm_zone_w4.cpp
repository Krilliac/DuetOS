// W4-8: host unit tests for kernel/mm/zone.cpp (explicit Zone::Dma boot state,
// SKIP instead of WARN when Zone::Dma is empty because the kernel image covers
// <16 MiB, active ceiling + non-null enforcement for Zone::Dma32 and
// Zone::Normal, and full Zone::Dma check when frames below 16 MiB exist).

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/zone.h"

#include <csetjmp>
#include <cstring>
#include <string>
#include <vector>

using namespace duetos;
using namespace duetos::mm;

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

u64 g_mock_dma_free = 0;
PhysAddr g_mock_dma_frame = kNullFrame;
PhysAddr g_mock_dma32_frame = 0x0200'0000ULL;
PhysAddr g_mock_normal_frame = 0x1'0000'0000ULL;
u64 g_alloc_calls = 0;
u64 g_free_calls = 0;
u64 g_dma_alloc_attempts = 0;

void ResetHarness()
{
    g_logs.clear();
    g_serial.clear();
    g_expect_panic = false;
    g_last_panic_msg.clear();
    g_last_panic_val = 0;
    g_mock_dma_free = 0;
    g_mock_dma_frame = kNullFrame;
    g_mock_dma32_frame = 0x0200'0000ULL;
    g_mock_normal_frame = 0x1'0000'0000ULL;
    g_alloc_calls = 0;
    g_free_calls = 0;
    g_dma_alloc_attempts = 0;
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

bool RunExpectPanic(void (*fn)())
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
    return panicked;
}

} // namespace

namespace duetos::arch
{
void SerialWrite(const char* s)
{
    if (s != nullptr)
        g_serial += s;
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

u64 FreeFramesInRange(PhysAddr max_phys)
{
    if (max_phys == kZoneDmaCeiling)
        return g_mock_dma_free;
    return 1024u;
}

void FreeFrame(PhysAddr)
{
    ++g_free_calls;
}
} // namespace duetos::mm

namespace
{

void TestEmptyDmaZoneReportsSkipWithoutWarn()
{
    ResetHarness();
    g_mock_dma_free = 0;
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
    g_mock_dma_free = 42;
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
    // Dma32 returning null must PANIC rather than silently WARN-skip.
    ResetHarness();
    g_mock_dma_free = 0;
    g_mock_dma32_frame = kNullFrame;
    EXPECT_TRUE(RunExpectPanic(ZoneSelfTest));

    // Normal returning null must PANIC rather than silently WARN-skip.
    ResetHarness();
    g_mock_dma_free = 0;
    g_mock_normal_frame = kNullFrame;
    EXPECT_TRUE(RunExpectPanic(ZoneSelfTest));

    // Dma32 returning a frame at/above 4 GiB must PANIC on ceiling check.
    ResetHarness();
    g_mock_dma_free = 0;
    g_mock_dma32_frame = kZoneDma32Ceiling;
    EXPECT_TRUE(RunExpectPanic(ZoneSelfTest));

    // Populated Dma returning a frame at/above 16 MiB must PANIC on ceiling check.
    ResetHarness();
    g_mock_dma_free = 10;
    g_mock_dma_frame = kZoneDmaCeiling;
    EXPECT_TRUE(RunExpectPanic(ZoneSelfTest));
}

} // namespace

int main()
{
    TestEmptyDmaZoneReportsSkipWithoutWarn();
    TestPopulatedDmaZoneExercisesAndVerifiesCeiling();
    TestRequiredZonesAndCeilingsEnforced();
    return duetos_host_test::finish_main("mm_zone_w4");
}
