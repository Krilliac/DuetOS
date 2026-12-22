// Hosted test (boot-07): the [boot-report] measures total_ms from the same
// TSC stamp as first_compose_ms (kernel entry, not the moment the clock came
// online), converts pre-clock phases to milliseconds, and lists the ten
// slowest bring-up steps and initcalls.
//
// Compiles the real core/init.cpp + diag/boot_observe.cpp against a scripted
// TSC running at 1 GHz (1 ms == 1'000'000 ticks) and a captured serial port.

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/timer.h"
#include "core/init.h"
#include "core/panic.h"
#include "debug/probes.h"
#include "diag/boot_observe.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "test/smoke_profile.h"
#include "time/timekeeper.h"

#include <cstdio>
#include <cstdlib>
#include <string>

namespace
{
constexpr duetos::u64 kMs = 1'000'000; // ticks per millisecond at 1 GHz
duetos::u64 g_tsc = 5 * kMs;
bool g_clock_online = false;
std::string g_serial;

void Spend(duetos::u64 ms)
{
    g_tsc += ms * kMs;
}
} // namespace

namespace duetos::arch
{
u64 BootTimingFakeTscRead()
{
    return g_tsc;
}
u64 TimerTscFrequencyHz()
{
    return 1'000'000'000ULL;
}
void SerialWrite(const char* text)
{
    g_serial += text;
}
void SerialWriteHex(u64) {}
SerialLineGuard::SerialLineGuard() : m_flags(0), m_owned(false) {}
SerialLineGuard::~SerialLineGuard()
{
    (void)m_flags;
    (void)m_owned;
}
} // namespace duetos::arch

namespace duetos::core
{
const char* ErrorCodeName(ErrorCode)
{
    return "error";
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
void Panic(const char* subsystem, const char* message)
{
    std::printf("panic: %s: %s\n", subsystem, message);
    std::abort();
}
} // namespace duetos::core

namespace duetos::debug
{
u64 BootSelftestFailCount()
{
    return 0;
}
} // namespace duetos::debug

namespace duetos::test
{
SmokeProfile SmokeProfileGet()
{
    return SmokeProfile::None;
}
} // namespace duetos::test

namespace duetos::time
{
u64 MonotonicNs()
{
    return g_clock_online ? g_tsc : 0;
}
bool TscCalibrated()
{
    return false;
}
u64 TscToNanos(u64 ticks)
{
    return ticks;
}
} // namespace duetos::time

extern "C"
{
    void (*__init_array_start[1])() = {nullptr};
    void (*__init_array_end[1])() = {nullptr};
}

#define TscRead BootTimingFakeTscRead
#include "../../kernel/core/init.cpp"
#include "../../kernel/diag/boot_observe.cpp"
#undef TscRead

namespace
{
bool Has(const char* text)
{
    return g_serial.find(text) != std::string::npos;
}

duetos::core::Result<void> SlowInitcall()
{
    Spend(70);
    return {};
}

const char* const kShortSteps[] = {"s01", "s02", "s03", "s04", "s05", "s06",
                                   "s07", "s08", "s09", "s10", "s11", "s12"};
} // namespace

int main()
{
    using namespace duetos;
    core::InitcallRegisterOrPanic(core::Phase::Heap, "slow-initcall", SlowInitcall);

    (void)core::RunPhase(core::Phase::Earlycon);
    diag::BootStepMark("framebuffer");
    Spend(30);
    (void)core::RunPhase(core::Phase::Idt); // a phase boundary ends the step
    Spend(100);
    (void)core::RunPhase(core::Phase::Heap);
    for (u32 i = 0; i < 12; ++i)
    {
        diag::BootStepMark(kShortSteps[i]);
        Spend(i + 1);
    }
    diag::BootMarkFirstCompose(); // 30 + 100 + 70 + 78 = 278 ms after entry
    g_clock_online = true;
    (void)core::RunPhase(core::Phase::Time);
    Spend(22);
    diag::BootReportEmit();

    // Phases that ran before the clock carry milliseconds, not "unknown".
    EXPECT_TRUE(Has("[boot-report] phase=earlycon dur_ms=30\n"));
    EXPECT_TRUE(Has("[boot-report] phase=idt dur_ms=100\n"));
    EXPECT_TRUE(Has("[boot-report] phase=heap dur_ms=148\n"));
    // Entry to report: the same basis as first_compose_ms, so never below it.
    EXPECT_TRUE(Has("[boot-report] first_compose_ms=278\n"));
    EXPECT_TRUE(Has("[boot-report] total_ms=300\n"));
    // The ten slowest, longest first: the initcall, the step the phase
    // boundary closed, then s12 down to s05.
    std::string expected = "[boot-report] slow_step=slow-initcall ms=70\n"
                           "[boot-report] slow_step=framebuffer ms=30\n";
    for (u32 i = 12; i > 4; --i)
    {
        expected += "[boot-report] slow_step=" + std::string(kShortSteps[i - 1]) + " ms=" + std::to_string(i) + "\n";
    }
    EXPECT_TRUE(Has(expected.c_str()));
    EXPECT_FALSE(Has("slow_step=s04"));
    if (duetos_host_test::failure_count() != 0)
        std::printf("%s", g_serial.c_str());

    return duetos_host_test::finish_main("boot_report_timing");
}
