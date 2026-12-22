// test_fault_domain_lifecycle.cpp -- hosted ASan+UBSan tests for FaultDomain
// and Module lifecycle transitions (kernel/security/fault_domain.cpp +
// kernel/security/module.cpp):
//   - I4: Operator ModuleStop invalidates pre-stop pending watchdog restarts
//         under the transition guard, preserves pending restarts when teardown
//         refuses with Busy, and preserves genuinely subsequent MarkRestart
//         requests arriving after ModuleStop completes.
//   - I5: Init-phase ErrorCode::Busy after successful teardown leaves the
//         domain Stopped and re-arms restart_pending so the next watchdog tick
//         retries and recovers (while a successful manual ModuleStart clears
//         the stale pre-start pending mark).
//   - I6: Synchronized FaultDomainReadStatus snapshots, ModuleStateOf, and
//         ModuleRestart probe capture inside the transition guard (zero
//         unlocked state reads, zero torn Stopped+alive snapshots under
//         concurrent writer/reader stress, no spurious probe on Busy).

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "debug/probes.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "security/domain_dump.h"
#include "security/fault_domain.h"
#include "security/module.h"
#include "util/saturating.h"

#include <atomic>
#include <cstdlib>
#include <thread>
#include <vector>

using namespace duetos_host_test;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::core::Err;
using duetos::core::ErrorCode;
using duetos::core::FaultDomainEndTransition;
using duetos::core::FaultDomainGetMutable;
using duetos::core::FaultDomainId;
using duetos::core::FaultDomainMarkRestart;
using duetos::core::FaultDomainPublishLifecycleState;
using duetos::core::FaultDomainReadStatus;
using duetos::core::FaultDomainRegister;
using duetos::core::FaultDomainStatusSnapshot;
using duetos::core::FaultDomainTick;
using duetos::core::FaultDomainTryBeginTransition;
using duetos::core::ModuleState;
using duetos::core::Result;
using duetos::security::ModuleRestart;
using duetos::security::ModuleStart;
using duetos::security::ModuleStateOf;
using duetos::security::ModuleStop;

namespace
{

std::atomic<u64> g_now_ticks{1000ull};
std::atomic<u32> g_state_probe_count{0u};
std::atomic<u64> g_last_state_probe{0ull};

struct DomainBehavior
{
    std::atomic<u32> init_calls{0u};
    std::atomic<u32> teardown_calls{0u};
    std::atomic<u32> init_error{0u};     // 0=ok, 1=Busy, 2=OutOfMemory
    std::atomic<u32> teardown_error{0u}; // 0=ok, 1=Busy, 2=IoError
};

DomainBehavior g_stop_beh{};
DomainBehavior g_busy_init_beh{};
DomainBehavior g_busy_td_beh{};
DomainBehavior g_stress_beh{};

Result<void> RunInit(DomainBehavior& b)
{
    b.init_calls.fetch_add(1u, std::memory_order_relaxed);
    const u32 err = b.init_error.load(std::memory_order_acquire);
    if (err == 1u)
        return Err{ErrorCode::Busy};
    if (err == 2u)
        return Err{ErrorCode::OutOfMemory};
    return {};
}

Result<void> RunTeardown(DomainBehavior& b)
{
    b.teardown_calls.fetch_add(1u, std::memory_order_relaxed);
    const u32 err = b.teardown_error.load(std::memory_order_acquire);
    if (err == 1u)
        return Err{ErrorCode::Busy};
    if (err == 2u)
        return Err{ErrorCode::IoError};
    return {};
}

Result<void> StopInit()
{
    return RunInit(g_stop_beh);
}
Result<void> StopTeardown()
{
    return RunTeardown(g_stop_beh);
}

Result<void> BusyInit()
{
    return RunInit(g_busy_init_beh);
}
Result<void> BusyTeardown()
{
    return RunTeardown(g_busy_init_beh);
}

Result<void> BusyTdInit()
{
    return RunInit(g_busy_td_beh);
}
Result<void> BusyTdTeardown()
{
    return RunTeardown(g_busy_td_beh);
}

Result<void> StressInit()
{
    return RunInit(g_stress_beh);
}
Result<void> StressTeardown()
{
    return RunTeardown(g_stress_beh);
}

// I4: Operator ModuleStop invalidates pre-stop pending watchdog restart while
// preserving pending work if teardown returns Busy and allowing genuinely
// subsequent MarkRestart requests after stop completes.
void TestModuleStopPrecedenceOverPendingRestart()
{
    const FaultDomainId id = FaultDomainRegister("test.stop-precedence", StopInit, StopTeardown);
    EXPECT_TRUE(id != duetos::core::kFaultDomainInvalid);

    // 1. Mark running domain for restart, then stop it before FaultDomainTick:
    //    the next tick MUST NOT restart the operator-stopped domain.
    FaultDomainMarkRestart(id);
    FaultDomainStatusSnapshot snap{};
    EXPECT_TRUE(FaultDomainReadStatus(id, &snap));
    EXPECT_TRUE(snap.restart_pending);

    EXPECT_TRUE(bool(ModuleStop(id)));
    EXPECT_TRUE(FaultDomainReadStatus(id, &snap));
    EXPECT_TRUE(snap.state == ModuleState::Stopped);
    EXPECT_FALSE(snap.alive);
    EXPECT_FALSE(snap.restart_pending);
    EXPECT_EQ(g_stop_beh.teardown_calls.load(), 1u);
    EXPECT_EQ(g_stop_beh.init_calls.load(), 0u);

    FaultDomainTick();
    EXPECT_TRUE(ModuleStateOf(id) == ModuleState::Stopped);
    EXPECT_EQ(g_stop_beh.teardown_calls.load(), 1u);
    EXPECT_EQ(g_stop_beh.init_calls.load(), 0u);

    // 2. A genuinely subsequent MarkRestart AFTER stop completes IS honoured.
    FaultDomainMarkRestart(id);
    FaultDomainTick();
    EXPECT_TRUE(FaultDomainReadStatus(id, &snap));
    EXPECT_TRUE(snap.state == ModuleState::Running);
    EXPECT_TRUE(snap.alive);
    EXPECT_EQ(snap.restart_count, 1u);
    EXPECT_EQ(g_stop_beh.init_calls.load(), 1u);

    // 3. If ModuleStop hits teardown Busy (hardware untouched, stays Running),
    //    any pending restart MUST be preserved so the watchdog still recovers.
    g_stop_beh.teardown_error.store(1u, std::memory_order_release);
    FaultDomainMarkRestart(id);
    const auto stop_busy = ModuleStop(id);
    EXPECT_FALSE(bool(stop_busy));
    EXPECT_TRUE(stop_busy.error() == ErrorCode::Busy);
    EXPECT_TRUE(FaultDomainReadStatus(id, &snap));
    EXPECT_TRUE(snap.state == ModuleState::Running);
    EXPECT_TRUE(snap.alive);
    EXPECT_TRUE(snap.restart_pending);

    g_stop_beh.teardown_error.store(0u, std::memory_order_release);
    FaultDomainTick();
    EXPECT_TRUE(FaultDomainReadStatus(id, &snap));
    EXPECT_TRUE(snap.state == ModuleState::Running);
    EXPECT_EQ(snap.restart_count, 2u);
}

// I5: Init-phase ErrorCode::Busy after teardown leaves the domain Stopped and
// re-arms restart_pending so the next watchdog beat retries and recovers.
void TestInitBusyRequeuesConsumedWatchdogRestart()
{
    const FaultDomainId id = FaultDomainRegister("test.init-busy", BusyInit, BusyTeardown);
    EXPECT_TRUE(id != duetos::core::kFaultDomainInvalid);

    // 1. Watchdog drains pending restart; teardown succeeds, init returns Busy.
    //    Domain MUST be Stopped (alive=false) AND restart_pending MUST remain true.
    g_busy_init_beh.init_error.store(1u, std::memory_order_release);
    FaultDomainMarkRestart(id);
    FaultDomainTick();

    FaultDomainStatusSnapshot snap{};
    EXPECT_TRUE(FaultDomainReadStatus(id, &snap));
    EXPECT_TRUE(snap.state == ModuleState::Stopped);
    EXPECT_FALSE(snap.alive);
    EXPECT_TRUE(snap.restart_pending);
    EXPECT_EQ(snap.restart_count, 0u);
    EXPECT_EQ(g_busy_init_beh.teardown_calls.load(), 1u);
    EXPECT_EQ(g_busy_init_beh.init_calls.load(), 1u);

    // 2. Once the busy condition clears, the next FaultDomainTick retries and recovers.
    g_busy_init_beh.init_error.store(0u, std::memory_order_release);
    FaultDomainTick();
    EXPECT_TRUE(FaultDomainReadStatus(id, &snap));
    EXPECT_TRUE(snap.state == ModuleState::Running);
    EXPECT_TRUE(snap.alive);
    EXPECT_FALSE(snap.restart_pending);
    EXPECT_EQ(snap.restart_count, 1u);
    EXPECT_EQ(g_busy_init_beh.init_calls.load(), 2u);

    // 3. If init returns Busy again and the operator manually starts the module
    //    successfully before the next tick, the stale pending mark is cleared.
    g_busy_init_beh.init_error.store(1u, std::memory_order_release);
    FaultDomainMarkRestart(id);
    FaultDomainTick();
    EXPECT_TRUE(FaultDomainReadStatus(id, &snap));
    EXPECT_TRUE(snap.state == ModuleState::Stopped);
    EXPECT_TRUE(snap.restart_pending);

    g_busy_init_beh.init_error.store(0u, std::memory_order_release);
    EXPECT_TRUE(bool(ModuleStart(id)));
    EXPECT_TRUE(FaultDomainReadStatus(id, &snap));
    EXPECT_TRUE(snap.state == ModuleState::Running);
    EXPECT_FALSE(snap.restart_pending);
    const u32 inits_after_start = g_busy_init_beh.init_calls.load();
    FaultDomainTick();
    EXPECT_EQ(g_busy_init_beh.init_calls.load(), inits_after_start);
}

// I6: ModuleRestart captures probe before/after states inside the transition
// guard (no spurious probe on Busy), and concurrent FaultDomainReadStatus
// readers never race or observe impossible Stopped+alive tuples.
void TestSynchronizedStatusSnapshotsAndModuleRestartProbes()
{
    const FaultDomainId id = FaultDomainRegister("test.sync-status", StressInit, StressTeardown);
    EXPECT_TRUE(id != duetos::core::kFaultDomainInvalid);

    // 1. Busy ModuleRestart must NOT fire kModuleStateChange.
    g_state_probe_count.store(0u, std::memory_order_release);
    EXPECT_TRUE(FaultDomainTryBeginTransition(id));
    const auto busy_r = ModuleRestart(id);
    EXPECT_FALSE(bool(busy_r));
    EXPECT_TRUE(busy_r.error() == ErrorCode::Busy);
    EXPECT_EQ(g_state_probe_count.load(std::memory_order_acquire), 0u);
    FaultDomainEndTransition(id);

    // 2. Restart from Stopped -> Running reports exact (Stopped -> Running) probe.
    EXPECT_TRUE(bool(ModuleStop(id)));
    g_state_probe_count.store(0u, std::memory_order_release);
    EXPECT_TRUE(bool(ModuleRestart(id)));
    EXPECT_EQ(g_state_probe_count.load(std::memory_order_acquire), 1u);
    const u64 packed = g_last_state_probe.load(std::memory_order_acquire);
    EXPECT_EQ(static_cast<u32>(packed >> 32), id);
    EXPECT_EQ(static_cast<u8>((packed >> 8) & 0xFFu), static_cast<u8>(ModuleState::Stopped));
    EXPECT_EQ(static_cast<u8>(packed & 0xFFu), static_cast<u8>(ModuleState::Running));

    // 3. Concurrent writer + reader stress: 1 writer cycling Stop/Start/Restart,
    //    3 readers hammering FaultDomainReadStatus & ModuleStateOf.
    std::atomic<bool> done{false};
    std::atomic<u32> readers_ready{0u};
    std::atomic<u32> invalid_snapshots{0u};
    std::atomic<u32> total_reads{0u};

    std::vector<std::thread> readers;
    for (u32 t = 0; t < 3u; ++t)
    {
        readers.emplace_back(
            [&]()
            {
                u32 prev_restarts = 0u;
                readers_ready.fetch_add(1u, std::memory_order_release);
                while (!done.load(std::memory_order_acquire))
                {
                    FaultDomainStatusSnapshot s{};
                    if (!FaultDomainReadStatus(id, &s))
                        continue; // legitimate bounded seqlock contention refusal
                    if (s.state == ModuleState::Stopped && s.alive)
                        invalid_snapshots.fetch_add(1u, std::memory_order_relaxed);
                    if (s.restart_count < prev_restarts)
                        invalid_snapshots.fetch_add(1u, std::memory_order_relaxed);
                    prev_restarts = s.restart_count;
                    const ModuleState st = ModuleStateOf(id);
                    if (st != ModuleState::Stopped && st != ModuleState::Running && st != ModuleState::Crashed)
                        invalid_snapshots.fetch_add(1u, std::memory_order_relaxed);
                    total_reads.fetch_add(1u, std::memory_order_relaxed);
                }
            });
    }

    while (readers_ready.load(std::memory_order_acquire) < 3u)
        std::this_thread::yield();

    u32 writer_iters = 0u;
    while (writer_iters < 400u || (total_reads.load(std::memory_order_relaxed) == 0u && writer_iters < 4000u))
    {
        g_now_ticks.fetch_add(10000ull, std::memory_order_relaxed);
        EXPECT_TRUE(bool(ModuleRestart(id)));
        EXPECT_TRUE(bool(ModuleStop(id)));
        EXPECT_TRUE(bool(ModuleStart(id)));
        ++writer_iters;
        if (writer_iters >= 400u)
            std::this_thread::yield();
    }
    done.store(true, std::memory_order_release);
    for (std::thread& r : readers)
        r.join();

    EXPECT_EQ(invalid_snapshots.load(), 0u);
    EXPECT_TRUE(total_reads.load() > 0u);
    FaultDomainStatusSnapshot final_snap{};
    EXPECT_TRUE(FaultDomainReadStatus(id, &final_snap));
    EXPECT_TRUE(final_snap.state == ModuleState::Running);
    EXPECT_TRUE(final_snap.alive);
    EXPECT_EQ(final_snap.restart_count, 1u + writer_iters);
}

// L17 r5 (B3): Watchdog teardown Busy must restore the pre-tick Running state
// (not leave state=Crashed with alive=true), and ModuleStart must refuse any
// live (alive=true) domain with BadState without consuming restart_pending or
// running init() on an already-live subsystem.
void TestWatchdogTeardownBusyRestoresStateAndBlocksModuleStart()
{
    const FaultDomainId id = FaultDomainRegister("test.watchdog-td-busy", BusyTdInit, BusyTdTeardown);
    EXPECT_TRUE(id != duetos::core::kFaultDomainInvalid);

    // 1. Watchdog drains a pending restart while teardown refuses with Busy.
    //    Pre-tick Running state and restart_pending MUST both be restored.
    g_busy_td_beh.teardown_error.store(1u, std::memory_order_release);
    FaultDomainMarkRestart(id);
    FaultDomainTick();

    FaultDomainStatusSnapshot snap{};
    EXPECT_TRUE(FaultDomainReadStatus(id, &snap));
    EXPECT_TRUE(snap.state == ModuleState::Running);
    EXPECT_TRUE(snap.alive);
    EXPECT_TRUE(snap.restart_pending);
    EXPECT_EQ(g_busy_td_beh.teardown_calls.load(), 1u);
    EXPECT_EQ(g_busy_td_beh.init_calls.load(), 0u);

    // ModuleStart on the still-Running domain MUST fail with BadState without
    // consuming restart_pending or calling init().
    const auto start_running = ModuleStart(id);
    EXPECT_FALSE(bool(start_running));
    EXPECT_TRUE(start_running.error() == ErrorCode::BadState);
    EXPECT_EQ(g_busy_td_beh.init_calls.load(), 0u);
    EXPECT_TRUE(FaultDomainReadStatus(id, &snap));
    EXPECT_TRUE(snap.restart_pending);

    // 2. Defense-in-depth: even if a live domain ever carries state=Crashed
    //    with alive=true, ModuleStart MUST still refuse with BadState and keep
    //    restart_pending intact (an alive domain requires ModuleRestart).
    EXPECT_TRUE(FaultDomainTryBeginTransition(id));
    FaultDomainPublishLifecycleState(id, /*alive=*/true, ModuleState::Crashed);
    FaultDomainEndTransition(id);

    const auto start_live_crashed = ModuleStart(id);
    EXPECT_FALSE(bool(start_live_crashed));
    EXPECT_TRUE(start_live_crashed.error() == ErrorCode::BadState);
    EXPECT_EQ(g_busy_td_beh.init_calls.load(), 0u);
    EXPECT_TRUE(FaultDomainReadStatus(id, &snap));
    EXPECT_TRUE(snap.alive);
    EXPECT_TRUE(snap.restart_pending);

    // 3. Once teardown is no longer Busy, the preserved pending restart runs.
    g_busy_td_beh.teardown_error.store(0u, std::memory_order_release);
    FaultDomainTick();
    EXPECT_TRUE(FaultDomainReadStatus(id, &snap));
    EXPECT_TRUE(snap.state == ModuleState::Running);
    EXPECT_TRUE(snap.alive);
    EXPECT_FALSE(snap.restart_pending);
    EXPECT_EQ(snap.restart_count, 1u);
    EXPECT_EQ(g_busy_td_beh.teardown_calls.load(), 2u);
    EXPECT_EQ(g_busy_td_beh.init_calls.load(), 1u);
}

// L17 r5 (B1): FaultDomainReadStatus must fail closed (return false and leave
// *out untouched) when bounded seqlock retries exhaust on an odd status_seq,
// while ModuleStateOf still safely returns the live atomic state.
void TestReadStatusFailsClosedOnSeqlockExhaustion()
{
    const FaultDomainId id = duetos::core::FaultDomainFind("test.watchdog-td-busy");
    EXPECT_TRUE(id != duetos::core::kFaultDomainInvalid);
    auto* d = FaultDomainGetMutable(id);
    EXPECT_TRUE(d != nullptr);
    if (d == nullptr)
        return;

    const u32 orig_seq = __atomic_load_n(&d->status_seq, __ATOMIC_ACQUIRE);
    __atomic_store_n(&d->status_seq, orig_seq | 1u, __ATOMIC_RELEASE);

    FaultDomainStatusSnapshot sentinel{};
    sentinel.state = ModuleState::Crashed;
    sentinel.restart_count = 0xDEADBEEFu;
    EXPECT_FALSE(FaultDomainReadStatus(id, &sentinel));
    EXPECT_EQ(sentinel.restart_count, 0xDEADBEEFu);
    EXPECT_TRUE(sentinel.state == ModuleState::Crashed);
    EXPECT_TRUE(ModuleStateOf(id) == ModuleState::Running);

    __atomic_store_n(&d->status_seq, orig_seq, __ATOMIC_RELEASE);
    FaultDomainStatusSnapshot recovered{};
    EXPECT_TRUE(FaultDomainReadStatus(id, &recovered));
    EXPECT_TRUE(recovered.state == ModuleState::Running);
    EXPECT_TRUE(recovered.alive);
    EXPECT_EQ(recovered.restart_count, 1u);
}

} // namespace

// --- Minimal kernel service stubs for fault_domain.cpp & module.cpp ----------

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::sched
{
u64 SchedNowTicks()
{
    return g_now_ticks.load(std::memory_order_acquire);
}
} // namespace duetos::sched

namespace duetos::core
{
const char* ErrorCodeName(ErrorCode)
{
    return "err";
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
LogLevel GetLogThreshold()
{
    return LogLevel::Warn;
}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
[[noreturn]] void Panic(const char*, const char*)
{
    std::abort();
}
[[noreturn]] void PanicWithValue(const char*, const char*, u64)
{
    std::abort();
}
} // namespace duetos::core

namespace duetos::debug
{
void ProbeFire(ProbeId id, u64, u64 v)
{
    if (id == ProbeId::kModuleStateChange)
    {
        g_last_state_probe.store(v, std::memory_order_release);
        g_state_probe_count.fetch_add(1u, std::memory_order_release);
    }
}
} // namespace duetos::debug

namespace duetos::security
{
void BeginDomainDump(::duetos::core::FaultDomainId, const DomainDumpEvidence&) {}
void EndDomainDump() {}
} // namespace duetos::security

namespace duetos::util
{
void SatLogClamp(const char*, u64, u64, void*) {}
} // namespace duetos::util

int main()
{
    TestModuleStopPrecedenceOverPendingRestart();
    TestInitBusyRequeuesConsumedWatchdogRestart();
    TestSynchronizedStatusSnapshotsAndModuleRestartProbes();
    TestWatchdogTeardownBusyRestoresStateAndBlocksModuleStart();
    TestReadStatusFailsClosedOnSeqlockExhaustion();
    return finish_main("fault_domain_lifecycle");
}
