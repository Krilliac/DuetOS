// Host test: orderly shutdown preparation and the shared storage flush.
//
// Covers kernel/power/shutdown.{h,cpp} (linked with DUETOS_HOST_TEST=1)
// and the pure NVMe normal-shutdown helpers in
// kernel/drivers/storage/nvme_shutdown.h:
//   1. phases run Filesystem -> BlockFlush -> ControllerOff whatever the
//      registration order, registration order within a phase, and the
//      ShutdownKind reaches every hook;
//   2. the latch: a later caller runs nothing and returns 0;
//   3. a CONCURRENT caller waits until the first caller's hooks have
//      finished before it returns (no chipset reset mid-flush);
//   4. panic and interrupts-off skip every hook without consuming the latch;
//   5. PowerFlushStorage runs only Filesystem + BlockFlush, is repeatable,
//      and does nothing once a shutdown has started;
//   6. nullptr arguments and a full table are refused;
//   7. sentinels are one decimal line each;
//   8. NVMe CC.SHN / CSTS.SHST bit helpers and the RTD3E budget clamp.

#include "host_test_helper.h"

#include "drivers/storage/nvme_shutdown.h"
#include "drivers/tpm/tpm_shutdown.h"
#include "log/klog.h"
#include "power/shutdown.h"

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>

using namespace duetos_host_test;
using duetos::u32;
using duetos::u64;
using namespace duetos::power;
using namespace duetos::drivers::storage;

namespace
{

std::string g_trace;
std::string g_serial;
ShutdownKind g_last_kind = ShutdownKind::Reboot;

void FsA(ShutdownKind k)
{
    g_trace += 'F';
    g_last_kind = k;
}
void FsB(ShutdownKind)
{
    g_trace += 'f';
}
void Blk(ShutdownKind)
{
    g_trace += 'B';
}
void Ctl(ShutdownKind k)
{
    g_trace += 'C';
    g_last_kind = k;
}

void Reset()
{
    PowerShutdownResetForHostTest();
    g_trace.clear();
    g_serial.clear();
}

bool SerialHas(const char* line)
{
    return g_serial.find(line) != std::string::npos;
}

void TestPhaseOrderAndLatch()
{
    Reset();
    // Registered in scrambled order on purpose.
    EXPECT_TRUE(PowerShutdownRegister("ctl", ShutdownPhase::ControllerOff, &Ctl));
    EXPECT_TRUE(PowerShutdownRegister("blk", ShutdownPhase::BlockFlush, &Blk));
    EXPECT_TRUE(PowerShutdownRegister("fs-a", ShutdownPhase::Filesystem, &FsA));
    EXPECT_TRUE(PowerShutdownRegister("fs-b", ShutdownPhase::Filesystem, &FsB));

    EXPECT_EQ(PowerShutdownPrepare(ShutdownKind::PowerOff), 4u);
    EXPECT_STREQ(g_trace.c_str(), "FfBC");
    EXPECT_TRUE(g_last_kind == ShutdownKind::PowerOff);
    EXPECT_TRUE(SerialHas("[shutdown] prepare kind=poweroff\n"));
    EXPECT_TRUE(SerialHas("[shutdown] prepare done hooks=4\n"));

    // Latch: a later caller runs nothing.
    EXPECT_EQ(PowerShutdownPrepare(ShutdownKind::Reboot), 0u);
    EXPECT_STREQ(g_trace.c_str(), "FfBC");
    // ... and the storage flush is off for good once shutdown started.
    EXPECT_EQ(PowerFlushStorage(), 0u);
    EXPECT_STREQ(g_trace.c_str(), "FfBC");
}

void TestFlushStorageRepeatableAndPhaseLimited()
{
    Reset();
    EXPECT_TRUE(PowerShutdownRegister("ctl", ShutdownPhase::ControllerOff, &Ctl));
    EXPECT_TRUE(PowerShutdownRegister("blk", ShutdownPhase::BlockFlush, &Blk));
    EXPECT_TRUE(PowerShutdownRegister("fs-a", ShutdownPhase::Filesystem, &FsA));

    EXPECT_EQ(PowerFlushStorage(), 2u);
    EXPECT_EQ(PowerFlushStorage(), 2u);    // repeatable: every suspend attempt flushes
    EXPECT_STREQ(g_trace.c_str(), "FBFB"); // ControllerOff never runs on a flush
    EXPECT_TRUE(g_last_kind == ShutdownKind::PowerOff);
    EXPECT_TRUE(SerialHas("[power] storage flush hooks=2\n"));

    // A flush does not consume the shutdown latch.
    EXPECT_EQ(PowerShutdownPrepare(ShutdownKind::Reboot), 3u);
    EXPECT_STREQ(g_trace.c_str(), "FBFBFBC");
    EXPECT_TRUE(g_last_kind == ShutdownKind::Reboot);
    EXPECT_TRUE(SerialHas("[shutdown] prepare kind=reboot\n"));
}

void TestPanicAndIrqsOffSkipWithoutConsumingLatch()
{
    Reset();
    EXPECT_TRUE(PowerShutdownRegister("blk", ShutdownPhase::BlockFlush, &Blk));

    PowerShutdownSetPanicForHostTest(true);
    EXPECT_EQ(PowerShutdownPrepare(ShutdownKind::Reboot), 0u);
    EXPECT_EQ(PowerFlushStorage(), 0u);
    EXPECT_TRUE(g_trace.empty());
    EXPECT_TRUE(SerialHas("[shutdown] prepare skipped panic\n"));
    PowerShutdownSetPanicForHostTest(false);

    PowerShutdownSetIrqsOffForHostTest(true);
    EXPECT_EQ(PowerShutdownPrepare(ShutdownKind::Reboot), 0u);
    EXPECT_EQ(PowerFlushStorage(), 0u);
    EXPECT_TRUE(g_trace.empty());
    EXPECT_TRUE(SerialHas("[shutdown] prepare skipped irqs-off\n"));
    PowerShutdownSetIrqsOffForHostTest(false);

    // Neither skip consumed the latch.
    EXPECT_EQ(PowerShutdownPrepare(ShutdownKind::Reboot), 1u);
    EXPECT_STREQ(g_trace.c_str(), "B");
    EXPECT_EQ(PowerShutdownPrepare(ShutdownKind::Reboot), 0u); // done: returns, does not hang
}

// --- concurrent caller -----------------------------------------------------
// The first caller's hook blocks until the second caller is observed
// waiting (its yield seam ran), then finishes. The second caller must not
// return before the hook finished, and must not run the hook itself.
std::atomic<bool> g_hook_entered{false};
std::atomic<bool> g_loser_waiting{false};
std::atomic<bool> g_hook_finished{false};
std::atomic<u32> g_hook_runs{0};
std::atomic<bool> g_hook_saw_loser{false};

void SlowHook(ShutdownKind)
{
    g_hook_runs.fetch_add(1);
    g_hook_entered.store(true);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (!g_loser_waiting.load() && std::chrono::steady_clock::now() < deadline)
        std::this_thread::yield();
    g_hook_saw_loser.store(g_loser_waiting.load());
    // Give a non-waiting loser every chance to return early.
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    g_hook_finished.store(true);
}

void LoserYield()
{
    g_loser_waiting.store(true);
    std::this_thread::yield();
}

void TestConcurrentCallerWaitsForFlush()
{
    Reset();
    g_hook_entered = false;
    g_loser_waiting = false;
    g_hook_finished = false;
    g_hook_runs = 0;
    g_hook_saw_loser = false;
    EXPECT_TRUE(PowerShutdownRegister("slow", ShutdownPhase::BlockFlush, &SlowHook));
    PowerShutdownSetYieldForHostTest(&LoserYield);

    u32 winner_ran = 0;
    std::thread winner([&] { winner_ran = PowerShutdownPrepare(ShutdownKind::PowerOff); });
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (!g_hook_entered.load() && std::chrono::steady_clock::now() < deadline)
        std::this_thread::yield();
    EXPECT_TRUE(g_hook_entered.load());

    const u32 loser_ran = PowerShutdownPrepare(ShutdownKind::Reboot);
    const bool finished_before_loser_returned = g_hook_finished.load();
    winner.join();

    EXPECT_EQ(winner_ran, 1u);
    EXPECT_EQ(loser_ran, 0u);
    EXPECT_EQ(g_hook_runs.load(), 1u);
    EXPECT_TRUE(g_hook_saw_loser.load());        // the loser really waited ...
    EXPECT_TRUE(finished_before_loser_returned); // ... until the flush was over
}

void TestRegistrationLimits()
{
    Reset();
    EXPECT_FALSE(PowerShutdownRegister(nullptr, ShutdownPhase::BlockFlush, &Blk));
    EXPECT_FALSE(PowerShutdownRegister("x", ShutdownPhase::BlockFlush, nullptr));
    for (u32 i = 0; i < kPowerShutdownMaxHooks; ++i)
        EXPECT_TRUE(PowerShutdownRegister("fill", ShutdownPhase::BlockFlush, &Blk));
    EXPECT_FALSE(PowerShutdownRegister("overflow", ShutdownPhase::BlockFlush, &Blk));
    EXPECT_EQ(PowerShutdownPrepare(ShutdownKind::Reboot), kPowerShutdownMaxHooks);
    EXPECT_TRUE(SerialHas("[shutdown] prepare done hooks=16\n"));
}

void TestNvmeShutdownBits()
{
    static_assert(NvmeCcWithNormalShutdown(0x00460001u) == 0x00464001u, "EN + IOSQES/IOCQES kept, SHN=01b");
    EXPECT_EQ(NvmeCcWithNormalShutdown(0x00460001u), 0x00464001u);
    EXPECT_EQ(NvmeCcWithNormalShutdown(0x0046C001u), 0x00464001u); // abrupt (11b) -> normal (01b)
    EXPECT_EQ(NvmeCcWithNormalShutdown(0x00468001u), 0x00464001u); // 10b -> 01b
    EXPECT_EQ(NvmeCstsShutdownState(0x00000009u), kNvmeShstComplete);
    EXPECT_TRUE(NvmeCstsShutdownDone(0x00000009u));  // RDY + SHST=10b
    EXPECT_TRUE(NvmeCstsShutdownDone(0x00000008u));  // RDY clear, SHST=10b
    EXPECT_FALSE(NvmeCstsShutdownDone(0x00000005u)); // SHST=01b: in progress
    EXPECT_FALSE(NvmeCstsShutdownDone(0x00000001u)); // SHST=00b: not started
    EXPECT_FALSE(NvmeCstsShutdownDone(0xFFFFFFFFu)); // device gone is never complete
    EXPECT_EQ(NvmeShutdownBudgetMs(0u), kNvmeShutdownFloorMs);
    EXPECT_EQ(NvmeShutdownBudgetMs(1u), kNvmeShutdownFloorMs);
    EXPECT_EQ(NvmeShutdownBudgetMs(8'000'000u), 8000u);
    EXPECT_EQ(NvmeShutdownBudgetMs(8'000'001u), 8001u); // rounds up
    EXPECT_EQ(NvmeShutdownBudgetMs(0xFFFFFFFFu), kNvmeShutdownCapMs);
}

// The TPM hook gives up on a chip that never answers, and the rest of the
// shutdown still runs.
struct FakeTpm
{
    u32 answer_after_polls; // 0 = never
    duetos::drivers::tpm::TpmShutdownOutcome answer;
    bool can_start;
    u32 polls;
    u64 slept_ms;
};
FakeTpm g_tpm{};
duetos::drivers::tpm::TpmShutdownOutcome g_tpm_outcome{};

bool FakeTpmStart(void*)
{
    return g_tpm.can_start;
}

duetos::drivers::tpm::TpmShutdownOutcome FakeTpmPoll(void*)
{
    ++g_tpm.polls;
    if (g_tpm.answer_after_polls == 0u || g_tpm.polls < g_tpm.answer_after_polls)
        return duetos::drivers::tpm::TpmShutdownOutcome::Pending;
    return g_tpm.answer;
}

void FakeTpmSleep(void*, u32 ms)
{
    g_tpm.slept_ms += ms;
}

void TpmHook(ShutdownKind)
{
    g_tpm_outcome = duetos::drivers::tpm::TpmShutdownRun({nullptr, &FakeTpmStart, &FakeTpmPoll, &FakeTpmSleep});
}

duetos::drivers::tpm::TpmShutdownOutcome RunTpmHook(u32 after, duetos::drivers::tpm::TpmShutdownOutcome answer,
                                                    bool can_start)
{
    PowerShutdownResetForHostTest();
    g_trace.clear();
    g_tpm = {after, answer, can_start, 0u, 0u};
    PowerShutdownRegister("tpm", ShutdownPhase::ControllerOff, &TpmHook);
    PowerShutdownRegister("ctl", ShutdownPhase::ControllerOff, &Ctl);
    EXPECT_EQ(PowerShutdownPrepare(ShutdownKind::PowerOff), 2u);
    EXPECT_TRUE(g_trace == "C"); // the hook after the TPM ran
    return g_tpm_outcome;
}

void TestTpmShutdownIsBounded()
{
    using Outcome = duetos::drivers::tpm::TpmShutdownOutcome;
    EXPECT_TRUE(RunTpmHook(0u, Outcome::Pending, true) == Outcome::TimedOut);
    EXPECT_EQ(g_tpm.slept_ms, duetos::drivers::tpm::kTpmShutdownLimitMs);
    EXPECT_TRUE(RunTpmHook(3u, Outcome::Acknowledged, true) == Outcome::Acknowledged);
    EXPECT_EQ(g_tpm.slept_ms, 20u);
    EXPECT_TRUE(RunTpmHook(1u, Outcome::Failed, true) == Outcome::Failed);
    EXPECT_TRUE(RunTpmHook(0u, Outcome::Pending, false) == Outcome::NotStarted);
    EXPECT_EQ(g_tpm.polls, 0u);
    PowerShutdownResetForHostTest();
}

} // namespace

// ---------------------------------------------------------------------------
// Minimal kernel symbol stubs for the linked kernel/power/shutdown.cpp
// ---------------------------------------------------------------------------

namespace duetos::arch
{
void SerialWrite(const char* s)
{
    g_serial += s;
}
} // namespace duetos::arch

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
} // namespace duetos::core

int main()
{
    TestPhaseOrderAndLatch();
    TestFlushStorageRepeatableAndPhaseLimited();
    TestPanicAndIrqsOffSkipWithoutConsumingLatch();
    TestConcurrentCallerWaitsForFlush();
    TestRegistrationLimits();
    TestNvmeShutdownBits();
    TestTpmShutdownIsBounded();
    return finish_main("power_shutdown");
}
