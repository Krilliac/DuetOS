// tests/host/test_canary_persistence_mode_h14.cpp
//
// Regression test for deep-pass triage H14 / B39 in
// `kernel/security/canary.cpp`: the persistence detector's response mode
// (`g_persistence_mode`) was a plain global written by PersistenceSetMode on
// one CPU (policy profile apply, attack-sim / purple-team save + restore)
// while file-write paths on other CPUs read it in PersistenceNote. That is a
// C++ data race (UB). The mode now goes through relaxed atomics, and
// PersistenceNote takes one snapshot so its log line, event payload and
// verdict agree.
//
// The concurrent section is the RED/GREEN proof under the TSan lane
// (DUETOS_HOST_TESTS_TSAN=ON): the old code reports a data race on
// g_persistence_mode there. Under ASan it still checks the serial contract.

#include "host_test_helper.h"

#include "diag/runtime_checker.h"
#include "log/klog.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "security/canary.h"
#include "security/event_ring.h"
#include "security/ir_runbook.h"
#include "util/random.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <mutex>
#include <thread>

namespace
{
std::mutex g_serial_mtx;
std::atomic<duetos::u64> g_kill_flags{0};
} // namespace

// ---- Host shims for the kernel symbols canary.cpp references. ----

namespace duetos::arch
{
void SerialWrite(const char*)
{
    // Serialised and discarded: the shim itself must not race under TSan.
    std::lock_guard<std::mutex> lock(g_serial_mtx);
}
void SerialWriteHex(u64)
{
    std::lock_guard<std::mutex> lock(g_serial_mtx);
}
} // namespace duetos::arch

namespace duetos::core
{
[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "PANIC %s: %s\n", subsystem ? subsystem : "?", message ? message : "?");
    std::abort();
}
[[noreturn]] void PanicWithValue(const char* subsystem, const char* message, u64 value)
{
    std::fprintf(stderr, "PANIC %s: %s (0x%llx)\n", subsystem ? subsystem : "?", message ? message : "?",
                 static_cast<unsigned long long>(value));
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void RuntimeCheckerNoteCanaryFileTouched() {}
void RuntimeCheckerNotePersistenceDrop() {}
Process* CurrentProcess()
{
    return nullptr;
}
u64 RandomU64()
{
    return 0x0123456789ABCDEFULL;
}
} // namespace duetos::core

namespace duetos::sched
{
void FlagCurrentForKill(KillReason, u32)
{
    g_kill_flags.fetch_add(1, std::memory_order_relaxed);
}
} // namespace duetos::sched

namespace duetos::security
{
void EventRingPublishKind(EventKind, u32, u64, u64, const char*) {}
void IrRunbookEmit(EventKind, u32) {}
} // namespace duetos::security

namespace
{

namespace sec = duetos::security;
using duetos::u32;
using duetos::u64;

constexpr const char* kRunKey = "/registry/HKLM/Software/Microsoft/Windows/CurrentVersion/Run";

void TestModeSetReadAndVerdict()
{
    EXPECT_EQ(sec::PersistenceModeRead(), sec::PersistenceMode::Advisory);
    EXPECT_TRUE(sec::PersistenceMatchesPath(kRunKey));

    const u64 kills_before = g_kill_flags.load();
    EXPECT_FALSE(sec::PersistenceCheck(kRunKey, "write")); // Advisory: logged, not denied
    EXPECT_EQ(g_kill_flags.load(), kills_before);

    sec::PersistenceSetMode(sec::PersistenceMode::Deny);
    EXPECT_EQ(sec::PersistenceModeRead(), sec::PersistenceMode::Deny);
    EXPECT_TRUE(sec::PersistenceCheck(kRunKey, "write")); // Deny: short-circuit + kill flag
    EXPECT_EQ(g_kill_flags.load(), kills_before + 1u);

    sec::PersistenceSetMode(sec::PersistenceMode::Advisory);
    EXPECT_EQ(sec::PersistenceModeRead(), sec::PersistenceMode::Advisory);
    EXPECT_FALSE(sec::PersistenceCheck(kRunKey, "write"));
}

// The canary wall ends the caller, so it may only name files no ordinary
// program writes. Lock files, keys, encrypted copies and documents are
// ordinary files.
void TestCanaryWallSparesOrdinaryNames()
{
    static const char* const kOrdinary[] = {
        "repo/.git/index.lock", "Cargo.lock",          "home/u/.ssh/id_rsa", "docs/important.docx", "out.enc",
        "backup.zip",           "a/secret.txt",        "a/passwords.txt",    "a/password.txt",      "important.doc",
        "important.txt",        "wallet.dat",          "invoices.pdf",       "payroll.xls",         "disk.aes",
        "server.rsa",           "a/lib.crypto",        "week1.pay",          "notes.txt",           "yarn.LOCK",
        "/canary-islands.txt",  "a/unlocked/file.txt", "a/clocked"};
    for (const char* path : kOrdinary)
    {
        const u64 kills_before = g_kill_flags.load();
        const bool refused = sec::CanaryCheck(path, "create");
        if (refused || g_kill_flags.load() != kills_before)
            std::fprintf(stderr, "ordinary name refused: %s\n", path);
        EXPECT_FALSE(refused);
        EXPECT_FALSE(sec::CanaryMatchesPath(path));
        EXPECT_FALSE(sec::CanaryMatchesSuspiciousExtension(path));
        EXPECT_EQ(g_kill_flags.load(), kills_before);
    }

    // What stays: DuetOS's own bait and the suffixes only ransomware uses.
    static const char* const kBait[] = {"/canary/x",         "DUETOS_CANARY.DAT", "docs/duetos_canary.dat",
                                        "DO_NOT_DELETE.TXT", "DUETOS_HONEY",      "a.locked",
                                        "a.encrypted",       "a.encrypt",         "a.crypt",
                                        "a.crypted",         "a.ransom",          "a.wcry",
                                        "a.wncry",           "a.cerber",          "a.thor",
                                        "a.paymrts",         "a.doxxed",          "docs/report.docx.LOCKED"};
    for (const char* path : kBait)
    {
        const u64 kills_before = g_kill_flags.load();
        EXPECT_TRUE(sec::CanaryCheck(path, "create"));
        EXPECT_EQ(g_kill_flags.load(), kills_before + 1u);
    }
}

void TestConcurrentModeFlipAndCheck()
{
    const sec::PersistenceStats& stats = sec::PersistenceStatsRead();
    const u64 total_before = stats.notes_total;
    const u64 adv_before = stats.notes_advisory;
    const u64 deny_before = stats.notes_denied;

    constexpr u32 kIters = 4000u;
    std::atomic<bool> start{false};
    std::thread writer(
        [&]()
        {
            while (!start.load(std::memory_order_acquire))
            {
            }
            for (u32 i = 0; i < kIters; ++i)
            {
                sec::PersistenceSetMode((i & 1u) != 0u ? sec::PersistenceMode::Deny : sec::PersistenceMode::Advisory);
            }
        });
    u32 reader_checks = 0;
    std::thread reader(
        [&]()
        {
            while (!start.load(std::memory_order_acquire))
            {
            }
            for (u32 i = 0; i < kIters; ++i)
            {
                const sec::PersistenceMode m = sec::PersistenceModeRead();
                if (m != sec::PersistenceMode::Advisory && m != sec::PersistenceMode::Deny)
                {
                    break; // torn / invalid value
                }
                (void)sec::PersistenceCheck(kRunKey, "write");
                ++reader_checks;
            }
        });
    start.store(true, std::memory_order_release);
    writer.join();
    reader.join();

    EXPECT_EQ(reader_checks, kIters);
    // Every note lands in exactly one of advisory / denied, decided by the
    // same snapshot that chose the log line.
    const u64 total = stats.notes_total - total_before;
    const u64 adv = stats.notes_advisory - adv_before;
    const u64 deny = stats.notes_denied - deny_before;
    EXPECT_EQ(total, static_cast<u64>(kIters));
    EXPECT_EQ(adv + deny, total);

    // kIters is even, so the last write left the mode Deny.
    EXPECT_EQ(sec::PersistenceModeRead(), sec::PersistenceMode::Deny);
    sec::PersistenceSetMode(sec::PersistenceMode::Advisory);
}

} // namespace

int main()
{
    TestModeSetReadAndVerdict();
    TestCanaryWallSparesOrdinaryNames();
    TestConcurrentModeFlipAndCheck();
    return duetos_host_test::finish_main("test_canary_persistence_mode_h14");
}
