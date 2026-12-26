// Deep Pass FIX-dp-sec-core-diag host regressions:
//   - gm:s10:00: HungTaskSelfTest must not destroy SelfTestFixture on the stack
//                while SelfTestVictimMain is still executing (ASan/TSan UAF+race).
//   - gm:s07:02: Panic() and PanicWithValue() must use lock-free trap recording
//                instead of blocking FixJournalRecord (which acquires g_lock).

#include "host_test_helper.h"

#include "diag/fix_journal.h"
#include "util/result.h"
#include "util/types.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>

using namespace duetos;

namespace
{

struct PanicHaltReached
{
};

// What a panic did, in order:
//   D dump written, S screen painted, X exit code of a smoke run, G stopped
//   for a debugger, W chipset watchdog let go, K wait for a key (with a screen
//   it never returns), H halt.
std::string g_steps;
bool g_exit_device = true;     // QEMU's isa-debug-exit ends the VM at X
bool g_screen = false;         // is there a framebuffer?
bool g_panic_wait_gdb = false; // panic_wait=gdb
bool g_smoke_profile = false;  // smoke=<profile>

std::atomic<bool> g_panic_in_progress{false};
std::atomic<u32> g_blocking_fix_record_calls{0};
std::atomic<u32> g_trap_fix_record_calls{0};
diag::FixDetector g_last_trap_detector = diag::FixDetector::None;
u64 g_last_trap_ctx_b = 0;

// Hung-task victim thread harness.
struct HostWaitQueue
{
    std::mutex mu;
    std::condition_variable cv;
    bool woken = false;
};

std::thread g_victim_thread;
std::mutex g_sched_mu;
std::condition_variable g_sched_cv;
bool g_victim_blocked = false;
u64 g_victim_block_start = 1000;
u64 g_now_ticks = 1000;
HostWaitQueue* g_active_wq = nullptr;

// Force the victim to linger past the bounded 64+256 yield loops in
// HungTaskSelfTest so a stack-allocated SelfTestFixture triggers live ASan
// stack-use-after-return / stack UAF and TSan data race on RED.
std::atomic<bool> g_delay_victim_exit{true};
// Let the victim thread start late, as on a CPU that has to be woken first.
std::atomic<bool> g_delay_victim_start{false};
// Another task has been blocked for longer than the self-test's grace window.
std::atomic<bool> g_long_blocked_neighbour{false};

} // namespace

#define KBP_PROBE(id) ((void)0)

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return std::malloc(static_cast<std::size_t>(bytes == 0 ? 1 : bytes));
}
void KFree(void* p)
{
    std::free(p);
}
} // namespace duetos::mm

namespace duetos::arch
{
void Cli() {}
void Sti() {}
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
bool PanicInProgress()
{
    return g_panic_in_progress.load();
}
bool PanicInProgressMark()
{
    return !g_panic_in_progress.exchange(true);
}
void SerialEnterPanicMode() {}
void NmiWatchdogDisable() {}
void LbrFreeze() {}
void PanicBroadcastNmi() {}
void PanicWaitPeersHalt(u64) {}
u64 ReadRsp()
{
    return 0;
}
u64 ReadRbp()
{
    return 0;
}
void TestExitSignal(u32)
{
    g_steps += 'X';
    if (g_exit_device)
        throw PanicHaltReached{};
}
[[noreturn]] void TestExit(u32)
{
    g_steps += 'X';
    throw PanicHaltReached{};
}
[[noreturn]] void Halt()
{
    g_steps += 'H';
    throw PanicHaltReached{};
}
} // namespace duetos::arch

namespace duetos::cpu
{
void CpuhpDumpStates() {}
} // namespace duetos::cpu

namespace duetos::test
{
enum class SmokeProfile : u8
{
    None = 0,
    Bringup = 1,
};
SmokeProfile SmokeProfileGet()
{
    return g_smoke_profile ? SmokeProfile::Bringup : SmokeProfile::None;
}
} // namespace duetos::test

namespace duetos::diag
{
enum class BootExitCode : u8
{
    Panic = 1,
};
u8 BootPhaseCurrent()
{
    return 0;
}
u32 EncodeExit(BootExitCode, u8)
{
    return 1;
}
bool PanicWaitArmed()
{
    return g_panic_wait_gdb;
}
// Comes back when the debugger says so, or at once without one
// (test_panic_endings).
void PanicWaitForDebugger()
{
    g_steps += 'G';
}
void SoftLockupDisable() {}
void TlbHistoryDump() {}
// Paints and returns: test-watchdog-nonblocking-contract.py holds the real one
// to that.
void BsodRender(const char*, const char*, u64, u64, u64, u64, bool)
{
    g_steps += 'S';
}
// Without a screen there is nobody to press a key; with one it never returns.
void BsodWaitForKey()
{
    if (!g_screen)
        return;
    g_steps += 'K';
    throw PanicHaltReached{};
}

namespace minidump
{
void EmitMinidump(u64, u64, u64, u32)
{
    g_steps += 'D';
}
} // namespace minidump

core::Result<void> FixJournalRecord(FixDetector, const char*, const char*, u64, u64)
{
    g_blocking_fix_record_calls.fetch_add(1u);
    return {};
}
void FixJournalRecordFromTrap(FixDetector detector, u64, u64)
{
    g_trap_fix_record_calls.fetch_add(1u);
    g_last_trap_detector = detector;
    g_last_trap_ctx_b = 0;
}
void FixJournalRecordFromTrap2(FixDetector detector, u64, u64 ctx_b, u64)
{
    g_trap_fix_record_calls.fetch_add(1u);
    g_last_trap_detector = detector;
    g_last_trap_ctx_b = ctx_b;
}
} // namespace duetos::diag

namespace duetos::drivers::watchdog
{
// The real one starts the chipset watchdog's countdown (test_chipset_watchdog).
void WatchdogPanicDone()
{
    g_steps += 'W';
}
} // namespace duetos::drivers::watchdog

extern "C" void duetos_arch_PanicCaptureShim() {}

namespace duetos::core
{
void EmitPanicPrecis(const char*, const char*, bool, u64, u64) {}
void BeginCrashDump(const char*, const char*, const u64*) {}
void DumpDiagnostics(u64, u64, u64) {}
void DumpPeerCpuSnapshots() {}
void DumpEventTraceTail() {}
void EndCrashDump() {}

// Verbatim kernel Panic + PanicWithValue extracted from kernel/core/panic.cpp.
#include "dp_sec_panic_fn.inc"
#include "dp_sec_panic_val_fn.inc"
} // namespace duetos::core

namespace duetos::sched
{
struct WaitQueue
{
    u64 id = 0;
};
struct TaskCreateResult
{
    bool created = false;
    u64 tid = 0;
};
struct SchedBlockedTaskInfo
{
    u64 id = 0;
    const char* name = nullptr;
    u64 block_start_tick = 0;
};
using TaskEntry = void (*)(void*);

TaskCreateResult SchedCreate(TaskEntry entry, void* arg, const char*)
{
    {
        std::lock_guard<std::mutex> g(g_sched_mu);
        g_victim_blocked = false;
        g_victim_block_start = g_now_ticks;
        delete g_active_wq;
        g_active_wq = new HostWaitQueue{};
    }
    g_victim_thread = std::thread(
        [entry, arg]()
        {
            if (g_delay_victim_start.load())
                std::this_thread::sleep_for(std::chrono::milliseconds(150));
            try
            {
                entry(arg);
            }
            catch (const PanicHaltReached&)
            {
                // SchedExit throws PanicHaltReached to unwind the victim thread cleanly.
            }
        });
    // The self-test looks for the blocked victim for a bounded number of yields.
    // On a busy host those pass before the new thread first runs, so wait for it.
    {
        std::unique_lock<std::mutex> lk(g_sched_mu);
        g_sched_cv.wait(lk, []() { return g_victim_blocked; });
    }
    return TaskCreateResult{true, 42u};
}

void WaitQueueBlock(WaitQueue*)
{
    HostWaitQueue* wq = nullptr;
    {
        std::lock_guard<std::mutex> g(g_sched_mu);
        g_victim_blocked = true;
        wq = g_active_wq;
    }
    g_sched_cv.notify_all();
    {
        std::unique_lock<std::mutex> lk(wq->mu);
        wq->cv.wait(lk, [wq]() { return wq->woken; });
    }
    if (g_delay_victim_exit.load())
    {
        // Deliberately delay longer than HungTaskSelfTest's bounded yield loop so
        // a stack-local SelfTestFixture is destroyed while this thread still loops
        // back to read fx->please_exit.
        std::this_thread::sleep_for(std::chrono::milliseconds(40));
    }
    {
        std::lock_guard<std::mutex> g(g_sched_mu);
        g_victim_blocked = false;
    }
}

u64 WaitQueueWakeAll(WaitQueue*)
{
    HostWaitQueue* wq = nullptr;
    {
        std::lock_guard<std::mutex> g(g_sched_mu);
        wq = g_active_wq;
    }
    if (wq == nullptr)
        return 0;
    bool was_waiting = false;
    {
        std::lock_guard<std::mutex> lk(wq->mu);
        was_waiting = !wq->woken;
        wq->woken = true;
    }
    wq->cv.notify_all();
    return was_waiting ? 1u : 0u;
}

void SchedYield()
{
    std::this_thread::yield();
}

// 100 Hz, like the kernel's tick.
void SchedSleepTicks(u64 ticks)
{
    std::this_thread::sleep_for(std::chrono::milliseconds(10 * ticks));
}

[[noreturn]] void SchedExit()
{
    throw PanicHaltReached{};
}

u64 SchedSnapshotBlockedTasks(SchedBlockedTaskInfo* out, u64 cap)
{
    std::lock_guard<std::mutex> g(g_sched_mu);
    if (!g_victim_blocked || cap == 0)
        return 0;
    out[0] = SchedBlockedTaskInfo{42u, "hung-task-selftest-victim", g_victim_block_start};
    if (!g_long_blocked_neighbour.load() || cap == 1)
        return 1;
    out[1] = SchedBlockedTaskInfo{43u, "reader", g_now_ticks - 400u};
    return 2;
}

u64 SchedSelftestRewindBlockStart(const char*, u64 delta)
{
    std::lock_guard<std::mutex> g(g_sched_mu);
    g_victim_block_start = (g_now_ticks > delta) ? (g_now_ticks - delta) : 0;
    return 1;
}

u64 SchedNowTicks()
{
    return g_now_ticks;
}
} // namespace duetos::sched

namespace duetos::diag
{
namespace
{
constexpr u32 kMaxConcurrentHungTracks = 32;
constexpr u64 kMaxBlockedSnapshotEntries = 16;
struct HungTaskSlot
{
    u64 warned_tid;
    u64 warned_at_tick;
};
HungTaskSlot g_slots[kMaxConcurrentHungTracks] = {};
u64 g_warnings_total = 0;
bool g_self_test_in_progress = false;

u64 TickInternal(u64 now_ticks, u64 threshold_ticks, bool saturated_progress)
{
    if (now_ticks == 0)
        return 0;
    const u64 eff_threshold = saturated_progress ? (threshold_ticks * 2u) : threshold_ticks;
    sched::SchedBlockedTaskInfo snap[kMaxBlockedSnapshotEntries];
    const u64 count = sched::SchedSnapshotBlockedTasks(snap, kMaxBlockedSnapshotEntries);
    u64 emitted = 0;
    for (u64 i = 0; i < count; ++i)
    {
        if (now_ticks <= snap[i].block_start_tick)
            continue;
        if (now_ticks - snap[i].block_start_tick < eff_threshold)
            continue;
        bool already = false;
        for (u32 s = 0; s < kMaxConcurrentHungTracks; ++s)
        {
            if (g_slots[s].warned_tid == snap[i].id)
            {
                already = true;
                break;
            }
        }
        if (already)
            continue;
        for (u32 s = 0; s < kMaxConcurrentHungTracks; ++s)
        {
            if (g_slots[s].warned_tid == 0)
            {
                g_slots[s].warned_tid = snap[i].id;
                g_slots[s].warned_at_tick = now_ticks;
                break;
            }
        }
        __atomic_fetch_add(&g_warnings_total, 1u, __ATOMIC_RELAXED);
        ++emitted;
    }
    return emitted;
}

// Verbatim SelfTestFixture + SelfTestVictimMain + HungTaskSelfTest from kernel/diag/hung_task.cpp.
#include "dp_sec_hung_task_selftest.inc"

} // namespace duetos::diag

namespace
{

// gm:s07:02 -- Panic and PanicWithValue must never call blocking FixJournalRecord.
void TestGmS0702PanicUsesLockFreeFixJournalRecorder()
{
    g_panic_in_progress.store(false);
    g_blocking_fix_record_calls.store(0);
    g_trap_fix_record_calls.store(0);
    bool halted = false;
    try
    {
        core::Panic("test/subsys", "panic deadlock regression");
    }
    catch (const PanicHaltReached&)
    {
        halted = true;
    }
    EXPECT_TRUE(halted);
    EXPECT_EQ(g_blocking_fix_record_calls.load(), 0u);
    EXPECT_EQ(g_trap_fix_record_calls.load(), 1u);
    EXPECT_EQ(static_cast<u8>(g_last_trap_detector), static_cast<u8>(diag::FixDetector::KassertFail));

    g_panic_in_progress.store(false);
    g_blocking_fix_record_calls.store(0);
    g_trap_fix_record_calls.store(0);
    g_last_trap_ctx_b = 0;
    halted = false;
    try
    {
        core::PanicWithValue("test/subsys", "panic value deadlock regression", 0xCAFEBABEULL);
    }
    catch (const PanicHaltReached&)
    {
        halted = true;
    }
    EXPECT_TRUE(halted);
    EXPECT_EQ(g_blocking_fix_record_calls.load(), 0u);
    EXPECT_EQ(g_trap_fix_record_calls.load(), 1u);
    EXPECT_EQ(static_cast<u8>(g_last_trap_detector), static_cast<u8>(diag::FixDetector::KassertFail));
    EXPECT_EQ(g_last_trap_ctx_b, 0xCAFEBABEULL);
}

std::string RunPanic(bool with_value, bool recursive = false)
{
    g_panic_in_progress.store(recursive);
    g_steps.clear();
    try
    {
        if (with_value)
            core::PanicWithValue("test/subsys", "how a panic ends", 1);
        else
            core::Panic("test/subsys", "how a panic ends");
    }
    catch (const PanicHaltReached&)
    {
    }
    g_panic_in_progress.store(false);
    return g_steps;
}

void ExpectSteps(const std::string& got, const char* want, int line)
{
    if (got == want)
        return;
    std::fprintf(stderr, "%s:%d: FAIL: panic did %s, expected %s\n", __FILE__, line, got.c_str(), want);
    ++::duetos_host_test::failure_count();
}
#define EXPECT_STEPS(got, want) ExpectSteps((got), (want), __LINE__)

// Every way a panic ends hands the machine to the chipset watchdog, after the
// dump is on disk and never before: a panicked machine that stays halted for
// good never falls back to its old boot slot, one that is reset too early has
// no dump. Also a panic inside a panic, which ends without a dump, and also on
// a machine with a screen, where the panic ends in the wait for a key.
void TestTheDumpThenTheWatchdogThenTheKey()
{
    for (const bool with_value : {false, true})
    {
        for (const bool screen : {false, true})
        {
            g_screen = screen;
            EXPECT_STEPS(RunPanic(with_value), screen ? "DSWK" : "DSWH");
            EXPECT_STEPS(RunPanic(with_value, /*recursive=*/true), "WH");
        }
    }
    g_screen = false;
}

// The screen asks for a key, so every machine that is still there after the
// exit code of a smoke run (no isa-debug-exit) or after the stop for a
// debugger must take one.
void TestTheKeyWorksAfterEveryEnding()
{
    for (const bool with_value : {false, true})
    {
        g_smoke_profile = true;
        g_screen = true;
        EXPECT_STEPS(RunPanic(with_value), "DSX");
        g_exit_device = false;
        EXPECT_STEPS(RunPanic(with_value), "DSXWK");
        // A smoke run does not stop for a debugger.
        g_panic_wait_gdb = true;
        EXPECT_STEPS(RunPanic(with_value), "DSXWK");
        g_smoke_profile = false;
        g_exit_device = true;
        EXPECT_STEPS(RunPanic(with_value), "DSGWK");
        g_screen = false;
        EXPECT_STEPS(RunPanic(with_value), "DSGWH");
        g_panic_wait_gdb = false;
    }
}

// gm:s10:00 -- HungTaskSelfTest must survive a delayed victim thread without stack UAF or TSan race.
void TestGmS1000HungTaskSelfTestNoStackUaf()
{
    g_delay_victim_exit.store(true);
    diag::HungTaskSelfTest();
    if (g_victim_thread.joinable())
        g_victim_thread.join();
    delete g_active_wq;
    g_active_wq = nullptr;
}

// A slow boot leaves other tasks blocked for longer than the grace window (300
// ticks) that the self-test checks. That is theirs, not a failed check.
// False after a panic: the victim then stays blocked, and no later case can run.
bool TestHungTaskSelfTestIgnoresOtherBlockedTasks()
{
    g_delay_victim_exit.store(false);
    g_long_blocked_neighbour.store(true);
    bool panicked = false;
    try
    {
        diag::HungTaskSelfTest();
    }
    catch (const PanicHaltReached&)
    {
        panicked = true;
    }
    EXPECT_FALSE(panicked);
    if (panicked)
    {
        g_victim_thread.detach();
        return false;
    }
    if (g_victim_thread.joinable())
        g_victim_thread.join();
    delete g_active_wq;
    g_active_wq = nullptr;
    g_long_blocked_neighbour.store(false);
    return true;
}

// The victim may start late: a sleeping CPU has to be woken first, and on a busy
// host that takes longer than any fixed number of yields. That is no reason to
// panic the boot. Runs last: after a panic the victim stays blocked for good.
void TestHungTaskSelfTestWaitsForASlowVictim()
{
    g_delay_victim_exit.store(false);
    g_delay_victim_start.store(true);
    bool panicked = false;
    try
    {
        diag::HungTaskSelfTest();
    }
    catch (const PanicHaltReached&)
    {
        panicked = true;
    }
    EXPECT_FALSE(panicked);
    if (panicked)
    {
        std::unique_lock<std::mutex> g(g_sched_mu);
        g_sched_cv.wait(g, []() { return g_victim_blocked; });
        g_victim_thread.detach();
        return;
    }
    if (g_victim_thread.joinable())
        g_victim_thread.join();
    delete g_active_wq;
    g_active_wq = nullptr;
}

} // namespace

int main()
{
    TestGmS0702PanicUsesLockFreeFixJournalRecorder();
    TestTheDumpThenTheWatchdogThenTheKey();
    TestTheKeyWorksAfterEveryEnding();
    TestGmS1000HungTaskSelfTestNoStackUaf();
    if (TestHungTaskSelfTestIgnoresOtherBlockedTasks())
        TestHungTaskSelfTestWaitsForASlowVictim();
    return duetos_host_test::finish_main("dp_sec_panic_hung_task");
}
