/*
 * tests/host/test_win32_gqcsex_wave23.cpp
 *
 * Wave 23 Track 14 standalone host unit tests:
 *   1. Production `kernel/ipc/iocp.cpp` (`IocpTryDequeueBatch` FIFO/wrap-around/
 *      bounds/closed-port behavior, `IocpSelfTest`, and multi-waiter `IocpClose`
 *      broadcast wakeup).
 *   2. Production `kernel/subsystems/win32/iocp_syscall.h` timeout & alertable
 *      flag contracts (sub-10ms ceil tick rounding `1..9 ms -> 1 tick`,
 *      `kIocpRemoveFlagAlertable` vs legacy 32-bit `DWORD` & `~u64{0}`, and
 *      NT `LARGE_INTEGER` 100 ns timeout conversion).
 *   3. `NtRemoveIoCompletionEx` & `GetQueuedCompletionStatusEx` validation,
 *      batch drain FIFO, non-zero per-entry `Internal` status handling,
 *      `WAIT_TIMEOUT`, `WAIT_IO_COMPLETION` (incl. cross-thread alertable wake),
 *      `ERROR_ABANDONED_WAIT_0` port close, and 64-bit / 32-bit ABI layouts.
 *   4. `GetOverlappedResultEx` / `GetOverlappedResult` state transitions
 *      (success preserving LastError, terminal failure, pending timeout,
 *      `hEvent` bit-0 masking, peer completion wake, and alertable APC wake).
 *
 * Compiles standalone under both Clang (`-Wall -Wextra -Wpedantic -Werror
 * -Wshadow -Wconversion -Wsign-conversion -fsanitize=address,undefined`) and
 * MSVC (`/W4 /WX /wd4127`).
 */

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "host_test_helper.h"

#include "ipc/handle_table.h"
#include "ipc/iocp.h"
#include "ipc/kobject.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "subsystems/win32/iocp_syscall.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <memory>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <vector>

namespace
{

constexpr std::uint64_t kHostMsPerTick = 2u;

std::mutex g_host_spinlock;
std::mutex g_kobject_lock;
std::mutex g_sched_map_lock;
std::unordered_map<const void*, std::unique_ptr<std::mutex>> g_mutex_map;
std::unordered_map<const void*, std::unique_ptr<std::condition_variable>> g_cv_map;
const auto g_host_epoch = std::chrono::steady_clock::now();

std::mutex& HostMutexFor(const void* key)
{
    std::lock_guard<std::mutex> lk(g_sched_map_lock);
    auto& slot = g_mutex_map[key];
    if (!slot)
        slot = std::make_unique<std::mutex>();
    return *slot;
}

std::condition_variable& HostCvFor(const void* key)
{
    std::lock_guard<std::mutex> lk(g_sched_map_lock);
    auto& slot = g_cv_map[key];
    if (!slot)
        slot = std::make_unique<std::condition_variable>();
    return *slot;
}

} // namespace

namespace duetos::core
{

[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "PANIC [%s]: %s\n", subsystem ? subsystem : "?", message ? message : "?");
    std::abort();
}

[[noreturn]] void PanicWithValue(const char* subsystem, const char* message, u64 value)
{
    std::fprintf(stderr, "PANIC [%s]: %s (0x%llx)\n", subsystem ? subsystem : "?", message ? message : "?",
                 static_cast<unsigned long long>(value));
    std::abort();
}

void Log(LogLevel, const char*, const char*, const char*, u32) {}

} // namespace duetos::core

namespace duetos::mm
{

void* KMalloc(u64 bytes)
{
    if (bytes == 0)
        return nullptr;
    return std::malloc(static_cast<std::size_t>(bytes));
}

void KFree(void* ptr)
{
    std::free(ptr);
}

} // namespace duetos::mm

namespace duetos::sync
{

IrqFlags SpinLockAcquire(SpinLock&)
{
    g_host_spinlock.lock();
    return IrqFlags{0};
}

void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_host_spinlock.unlock();
}

} // namespace duetos::sync

namespace duetos::sched
{

u64 SchedNowTicks()
{
    const auto elapsed =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - g_host_epoch).count();
    if (elapsed <= 0)
        return 0;
    return static_cast<u64>(elapsed) / kHostMsPerTick;
}

void MutexLock(Mutex* m)
{
    HostMutexFor(m).lock();
}

void MutexUnlock(Mutex* m)
{
    HostMutexFor(m).unlock();
}

void CondvarSignal(Condvar* cv)
{
    HostCvFor(cv).notify_one();
}

u64 CondvarBroadcast(Condvar* cv)
{
    HostCvFor(cv).notify_all();
    return 1;
}

WaitQueueBlockResult CondvarWaitCancellable(Condvar* cv, Mutex* m)
{
    std::mutex& mu = HostMutexFor(m);
    std::condition_variable& cond = HostCvFor(cv);
    std::unique_lock<std::mutex> ul(mu, std::adopt_lock);
    cond.wait(ul);
    ul.release();
    return WaitQueueBlockResult::Woken;
}

WaitQueueBlockResult CondvarWaitTimeoutCancellable(Condvar* cv, Mutex* m, u64 ticks)
{
    std::mutex& mu = HostMutexFor(m);
    std::condition_variable& cond = HostCvFor(cv);
    std::unique_lock<std::mutex> ul(mu, std::adopt_lock);
    const u64 clamped = (ticks > 500u) ? 500u : ticks;
    const auto st = cond.wait_for(ul, std::chrono::milliseconds(static_cast<std::int64_t>(clamped * kHostMsPerTick)));
    ul.release();
    return (st == std::cv_status::timeout) ? WaitQueueBlockResult::TimedOut : WaitQueueBlockResult::Woken;
}

} // namespace duetos::sched

namespace duetos::ipc
{

void KObjectInit(KObject* obj, KObjectType type, KObjectDestroyFn destroy)
{
    obj->type = type;
    obj->refcount = 1;
    obj->handle_count = 0;
    obj->destroy = destroy;
}

bool KObjectAcquire(KObject* obj)
{
    if (obj == nullptr)
        return false;
    std::lock_guard<std::mutex> guard(g_kobject_lock);
    if (obj->refcount == 0 || obj->refcount == static_cast<u32>(-1))
        return false;
    ++obj->refcount;
    return true;
}

void KObjectRelease(KObject* obj)
{
    if (obj == nullptr)
        return;
    KObjectDestroyFn destroy = nullptr;
    {
        std::lock_guard<std::mutex> guard(g_kobject_lock);
        if (obj->refcount == 0)
            return;
        --obj->refcount;
        if (obj->refcount == 0)
            destroy = obj->destroy;
    }
    if (destroy != nullptr)
        destroy(obj);
}

u32 KObjectRefcount(const KObject* obj)
{
    if (obj == nullptr)
        return 0;
    std::lock_guard<std::mutex> guard(g_kobject_lock);
    return obj->refcount;
}

} // namespace duetos::ipc

// Compile the real production HandleTable and IocpPort implementations directly
// so this standalone TU exercises the actual kernel ring, batch dequeue, and
// multi-waiter close broadcast paths.
#include "ipc/handle_table.cpp"
#include "ipc/iocp.cpp"

namespace
{

using duetos::i64;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::ipc::IocpClose;
using duetos::ipc::IocpCompletion;
using duetos::ipc::IocpInit;
using duetos::ipc::IocpPort;
using duetos::ipc::IocpSelfTest;
using duetos::ipc::IocpTryDequeueBatch;
using duetos::ipc::IocpTryPop;
using duetos::ipc::IocpTryPost;
using duetos::ipc::IocpWait;
using duetos::ipc::IocpWaitResult;
using duetos::ipc::kIocpTimeoutInfinite;
using duetos::subsystems::win32::IocpTimeoutArgIsAlertable;
using duetos::subsystems::win32::IocpTimeoutArgMs;
using duetos::subsystems::win32::IocpTimeoutMsToTicks;
using duetos::subsystems::win32::kIocpInfiniteMs;
using duetos::subsystems::win32::kIocpRemoveAbandoned;
using duetos::subsystems::win32::kIocpRemoveAlerted;
using duetos::subsystems::win32::kIocpRemoveDequeued;
using duetos::subsystems::win32::kIocpRemoveFlagAlertable;
using duetos::subsystems::win32::kIocpRemoveInvalid;
using duetos::subsystems::win32::kIocpRemoveTimedOut;
using duetos::subsystems::win32::kIocpRemoveUserApc;
using duetos::subsystems::win32::kIocpTimeoutInfiniteTicks;

// ===========================================================================
// Test 1: Real production `IocpTryDequeueBatch`, wrap-around & multi-waiter
//         `IocpClose` broadcast wakeup
// ===========================================================================

void TestIocpTryDequeueBatchAndMultiWaiterClose()
{
    // Run the full kernel boot self-test on the real implementation.
    IocpSelfTest();

    IocpPort port{};
    IocpInit(&port);

    // Null / zero / empty arguments must return 0 without mutating output.
    IocpCompletion out[40]{};
    out[0].completion_key = 0xDEADULL;
    EXPECT_EQ(IocpTryDequeueBatch(nullptr, out, 4u), 0u);
    EXPECT_EQ(IocpTryDequeueBatch(&port, nullptr, 4u), 0u);
    EXPECT_EQ(IocpTryDequeueBatch(&port, out, 0u), 0u);
    EXPECT_EQ(IocpTryDequeueBatch(&port, out, 4u), 0u);
    EXPECT_EQ(out[0].completion_key, 0xDEADULL);

    // Force ring wrap-around: post 24, pop 20 (tail=20, head=24, count=4),
    // then post 28 more (wraps head past kCapacity=32 to 20, count=32).
    for (u32 i = 0; i < 24u; ++i)
    {
        IocpCompletion c{};
        c.completion_key = 1000ULL + i;
        c.overlapped_user_va = 0x10000ULL + i;
        c.bytes_transferred = 64ULL + i;
        c.ntstatus = (i == 22u) ? 0xC0000011u : 0u;
        EXPECT_TRUE(IocpTryPost(&port, c));
    }
    EXPECT_EQ(IocpTryDequeueBatch(&port, out, 20u), 20u);
    for (u32 i = 0; i < 20u; ++i)
    {
        EXPECT_EQ(out[i].completion_key, 1000ULL + i);
    }
    EXPECT_EQ(port.count, 4u);

    for (u32 i = 24u; i < 52u; ++i)
    {
        IocpCompletion c{};
        c.completion_key = 1000ULL + i;
        c.overlapped_user_va = 0x10000ULL + i;
        c.bytes_transferred = 64ULL + i;
        c.ntstatus = (i == 40u) ? 0xC0000001u : 0u;
        EXPECT_TRUE(IocpTryPost(&port, c));
    }
    EXPECT_EQ(port.count, IocpPort::kCapacity);
    // Overflow at capacity must fail cleanly.
    IocpCompletion extra{};
    EXPECT_FALSE(IocpTryPost(&port, extra));

    // Drain in chunks across the wrap boundary (7 + 10 + 10 + 100 -> 5).
    const u32 chunks[4] = {7u, 10u, 10u, 100u};
    const u32 expect_n[4] = {7u, 10u, 10u, 5u};
    u32 cursor = 20u;
    for (u32 c_idx = 0; c_idx < 4u; ++c_idx)
    {
        const u32 got = IocpTryDequeueBatch(&port, out, chunks[c_idx]);
        EXPECT_EQ(got, expect_n[c_idx]);
        for (u32 j = 0; j < got; ++j)
        {
            EXPECT_EQ(out[j].completion_key, 1000ULL + cursor);
            EXPECT_EQ(out[j].overlapped_user_va, 0x10000ULL + cursor);
            EXPECT_EQ(out[j].bytes_transferred, 64ULL + cursor);
            if (cursor == 22u)
                EXPECT_EQ(out[j].ntstatus, 0xC0000011u);
            else if (cursor == 40u)
                EXPECT_EQ(out[j].ntstatus, 0xC0000001u);
            else
                EXPECT_EQ(out[j].ntstatus, 0u);
            ++cursor;
        }
    }
    EXPECT_EQ(cursor, 52u);
    EXPECT_EQ(port.count, 0u);
    EXPECT_EQ(IocpTryDequeueBatch(&port, out, 4u), 0u);

    // Multi-waiter close wakeup: two threads parked indefinitely MUST both wake
    // cleanly with `IocpWaitResult::Closed` without touching their outputs.
    std::atomic<u32> entered{0};
    IocpWaitResult r1 = IocpWaitResult::Failed;
    IocpWaitResult r2 = IocpWaitResult::Failed;
    IocpCompletion c1{};
    IocpCompletion c2{};
    c1.completion_key = 0x1111ULL;
    c2.completion_key = 0x2222ULL;

    std::thread w1(
        [&]()
        {
            entered.fetch_add(1u, std::memory_order_release);
            r1 = IocpWait(&port, &c1, kIocpTimeoutInfinite);
        });
    std::thread w2(
        [&]()
        {
            entered.fetch_add(1u, std::memory_order_release);
            r2 = IocpWait(&port, &c2, kIocpTimeoutInfinite);
        });

    while (entered.load(std::memory_order_acquire) < 2u)
        std::this_thread::yield();
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
    IocpClose(&port);

    w1.join();
    w2.join();
    EXPECT_EQ(r1, IocpWaitResult::Closed);
    EXPECT_EQ(r2, IocpWaitResult::Closed);
    EXPECT_EQ(c1.completion_key, 0x1111ULL);
    EXPECT_EQ(c2.completion_key, 0x2222ULL);
    EXPECT_EQ(IocpTryDequeueBatch(&port, out, 4u), 0u);
    EXPECT_FALSE(IocpTryPop(&port, &c1));
}

// ===========================================================================
// Test 2: Sub-10ms tick timeout rounding, alertable bit encoding & NT 100ns
//         LARGE_INTEGER Timeout conversion
// ===========================================================================

u64 HostNtdllIocpTimeoutMs(const i64* timeout_100ns, i64 now_ft)
{
    if (timeout_100ns == nullptr)
        return 0xFFFFFFFFULL;
    const i64 raw = *timeout_100ns;
    if (raw == 0)
        return 0ULL;
    u64 ns100 = 0ULL;
    if (raw < 0)
    {
        ns100 = 0ULL - static_cast<u64>(raw);
    }
    else
    {
        if (raw <= now_ft)
            return 0ULL;
        ns100 = static_cast<u64>(raw - now_ft);
    }
    u64 ms = (ns100 / 10000ULL) + ((ns100 % 10000ULL) != 0ULL ? 1ULL : 0ULL);
    if (ms >= 0xFFFFFFFFULL)
        ms = 0xFFFFFFFEULL;
    return ms;
}

void TestTimeoutRoundingAndAlertableEncoding()
{
    // Production `IocpTimeoutMsToTicks`: 0 -> 0; 1..9 -> 1 (never 0!); ceil/10.
    EXPECT_EQ(IocpTimeoutMsToTicks(0u), 0u);
    for (u64 ms = 1u; ms <= 9u; ++ms)
    {
        EXPECT_EQ(IocpTimeoutMsToTicks(ms), 1u);
    }
    EXPECT_EQ(IocpTimeoutMsToTicks(10u), 1u);
    EXPECT_EQ(IocpTimeoutMsToTicks(11u), 2u);
    EXPECT_EQ(IocpTimeoutMsToTicks(19u), 2u);
    EXPECT_EQ(IocpTimeoutMsToTicks(20u), 2u);
    EXPECT_EQ(IocpTimeoutMsToTicks(21u), 3u);
    EXPECT_EQ(IocpTimeoutMsToTicks(1000u), 100u);
    EXPECT_EQ(IocpTimeoutMsToTicks(0xFFFFFFFEu), (0xFFFFFFFEULL + 9ULL) / 10ULL);
    EXPECT_EQ(IocpTimeoutMsToTicks(kIocpInfiniteMs), kIocpTimeoutInfiniteTicks);
    EXPECT_EQ(IocpTimeoutMsToTicks(~u64{0}), kIocpTimeoutInfiniteTicks);

    // Production `IocpTimeoutArgIsAlertable` / `IocpTimeoutArgMs`:
    // Legacy 32-bit DWORDs and legacy `(u64)-1` MUST remain non-alertable.
    EXPECT_FALSE(IocpTimeoutArgIsAlertable(0u));
    EXPECT_FALSE(IocpTimeoutArgIsAlertable(5u));
    EXPECT_FALSE(IocpTimeoutArgIsAlertable(0xFFFFFFFFu));
    EXPECT_FALSE(IocpTimeoutArgIsAlertable(~u64{0}));
    EXPECT_EQ(IocpTimeoutArgMs(0u), 0u);
    EXPECT_EQ(IocpTimeoutArgMs(7u), 7u);
    EXPECT_EQ(IocpTimeoutArgMs(0xFFFFFFFFu), kIocpInfiniteMs);
    EXPECT_EQ(IocpTimeoutArgMs(~u64{0}), kIocpInfiniteMs);

    // Alertable bit (bit 62) with 0, sub-10ms, and INFINITE budgets.
    EXPECT_TRUE(IocpTimeoutArgIsAlertable(kIocpRemoveFlagAlertable | 0u));
    EXPECT_EQ(IocpTimeoutArgMs(kIocpRemoveFlagAlertable | 0u), 0u);
    EXPECT_EQ(IocpTimeoutMsToTicks(IocpTimeoutArgMs(kIocpRemoveFlagAlertable | 0u)), 0u);

    EXPECT_TRUE(IocpTimeoutArgIsAlertable(kIocpRemoveFlagAlertable | 3u));
    EXPECT_EQ(IocpTimeoutArgMs(kIocpRemoveFlagAlertable | 3u), 3u);
    EXPECT_EQ(IocpTimeoutMsToTicks(IocpTimeoutArgMs(kIocpRemoveFlagAlertable | 3u)), 1u);

    EXPECT_TRUE(IocpTimeoutArgIsAlertable(kIocpRemoveFlagAlertable | 0xFFFFFFFFu));
    EXPECT_EQ(IocpTimeoutArgMs(kIocpRemoveFlagAlertable | 0xFFFFFFFFu), kIocpInfiniteMs);
    EXPECT_EQ(IocpTimeoutMsToTicks(IocpTimeoutArgMs(kIocpRemoveFlagAlertable | 0xFFFFFFFFu)),
              kIocpTimeoutInfiniteTicks);

    // NT LARGE_INTEGER 100 ns timeout conversion (mirrors `ntdll_facades.c`).
    constexpr i64 kNowFt = 133000000000000000LL;
    EXPECT_EQ(HostNtdllIocpTimeoutMs(nullptr, kNowFt), 0xFFFFFFFFULL);
    const i64 t_zero = 0;
    EXPECT_EQ(HostNtdllIocpTimeoutMs(&t_zero, kNowFt), 0ULL);
    const i64 t_subms_1 = -1;
    const i64 t_subms_9999 = -9999;
    const i64 t_1ms = -10000;
    const i64 t_1ms_plus = -10001;
    const i64 t_50ms = -500000;
    const i64 t_min = std::numeric_limits<i64>::min();
    EXPECT_EQ(HostNtdllIocpTimeoutMs(&t_subms_1, kNowFt), 1ULL);
    EXPECT_EQ(HostNtdllIocpTimeoutMs(&t_subms_9999, kNowFt), 1ULL);
    EXPECT_EQ(HostNtdllIocpTimeoutMs(&t_1ms, kNowFt), 1ULL);
    EXPECT_EQ(HostNtdllIocpTimeoutMs(&t_1ms_plus, kNowFt), 2ULL);
    EXPECT_EQ(HostNtdllIocpTimeoutMs(&t_50ms, kNowFt), 50ULL);
    EXPECT_EQ(HostNtdllIocpTimeoutMs(&t_min, kNowFt), 0xFFFFFFFEULL); // finite cap, no UB

    // Absolute FILETIME timeouts.
    const i64 abs_past = kNowFt - 10000;
    const i64 abs_now = kNowFt;
    const i64 abs_future = kNowFt + 250001; // 25.0001 ms -> 26 ms
    EXPECT_EQ(HostNtdllIocpTimeoutMs(&abs_past, kNowFt), 0ULL);
    EXPECT_EQ(HostNtdllIocpTimeoutMs(&abs_now, kNowFt), 0ULL);
    EXPECT_EQ(HostNtdllIocpTimeoutMs(&abs_future, kNowFt), 26ULL);
}

// ===========================================================================
// Test 3: `NtRemoveIoCompletionEx` + `GetQueuedCompletionStatusEx` contracts
//         (64-bit + 32-bit layouts, validation, FIFO batch drain, alertable
//         `WAIT_IO_COMPLETION`, `WAIT_TIMEOUT`, `ERROR_ABANDONED_WAIT_0`)
// ===========================================================================

namespace gqcsex_harness
{

constexpr u32 kStatusSuccess = 0x00000000u;
constexpr u32 kStatusAbandonedWait0 = 0x00000080u;
constexpr u32 kStatusUserApc = 0x000000C0u;
constexpr u32 kStatusAlerted = 0x00000101u;
constexpr u32 kStatusTimeout = 0x00000102u;
constexpr u32 kStatusPending = 0x00000103u;
constexpr u32 kStatusUnsuccessful = 0xC0000001u;
constexpr u32 kStatusInvalidHandle = 0xC0000008u;
constexpr u32 kStatusInvalidParam = 0xC000000Du;
constexpr u32 kStatusEndOfFile = 0xC0000011u;

constexpr u32 kErrInvalidHandle = 6u;
constexpr u32 kErrGenFailure = 31u;
constexpr u32 kErrHandleEof = 38u;
constexpr u32 kErrInvalidParam = 87u;
constexpr u32 kWaitObject0 = 0u;
constexpr u32 kWaitIoCompletion = 0x000000C0u;
constexpr u32 kWaitTimeout = 258u;
constexpr u32 kErrAbandonedWait0 = 735u;
constexpr u32 kErrIoIncomplete = 996u;
constexpr u32 kInfinite = 0xFFFFFFFFu;

// Verify exact Win32 ABI sizes on both 64-bit (LLP64) and 32-bit (PE32).
struct OverlappedEntry64
{
    u64 lpCompletionKey;
    u64 lpOverlapped;
    u64 Internal;
    u32 dwNumberOfBytesTransferred;
    u32 _pad;
};
static_assert(sizeof(OverlappedEntry64) == 32);

struct OverlappedEntry32
{
    u32 lpCompletionKey;
    u32 lpOverlapped;
    u32 Internal;
    u32 dwNumberOfBytesTransferred;
};
static_assert(sizeof(OverlappedEntry32) == 16);

struct Overlapped64
{
    std::atomic<u64> Internal{0};
    std::atomic<u64> InternalHigh{0};
    u32 Offset = 0;
    u32 OffsetHigh = 0;
    u64 hEvent = 0;
};
static_assert(sizeof(Overlapped64) == 32);

struct Overlapped32
{
    std::atomic<u32> Internal{0};
    std::atomic<u32> InternalHigh{0};
    u32 Offset = 0;
    u32 OffsetHigh = 0;
    u32 hEvent = 0;
};
static_assert(sizeof(Overlapped32) == 20);

struct ThreadAlertState
{
    std::mutex mu;
    std::vector<u64> pending_apcs;
    std::vector<u64> executed_apcs;
    bool alerted = false;
    u32 last_error = 0;

    void QueueApc(u64 tag)
    {
        std::lock_guard<std::mutex> lk(mu);
        pending_apcs.push_back(tag);
    }

    void Alert()
    {
        std::lock_guard<std::mutex> lk(mu);
        alerted = true;
    }

    bool HasPendingApc()
    {
        std::lock_guard<std::mutex> lk(mu);
        return !pending_apcs.empty();
    }

    bool TestAndClearAlert()
    {
        std::lock_guard<std::mutex> lk(mu);
        const bool was = alerted;
        alerted = false;
        return was;
    }

    u32 NtTestAlert()
    {
        std::vector<u64> to_run;
        bool was_alerted = false;
        {
            std::lock_guard<std::mutex> lk(mu);
            to_run.swap(pending_apcs);
            was_alerted = alerted;
            alerted = false;
        }
        for (u64 tag : to_run)
        {
            executed_apcs.push_back(tag);
        }
        if (!to_run.empty())
            return kStatusUserApc;
        if (was_alerted)
            return kStatusAlerted;
        return kStatusSuccess;
    }
};

// Mirrors `SysIocpRemove` using the real `ipc::IocpPort` + `ipc::IocpWait`.
i64 SimulatedSysIocpRemove(IocpPort* port, ThreadAlertState& thr, u64* out_key, u64* out_ov, u64 out_iosb[2],
                           u64 raw_timeout)
{
    if (port == nullptr)
        return kIocpRemoveInvalid;

    const bool alertable = IocpTimeoutArgIsAlertable(raw_timeout);
    const u64 timeout_ticks = IocpTimeoutMsToTicks(IocpTimeoutArgMs(raw_timeout));

    IocpCompletion c{};
    IocpWaitResult wr = IocpWaitResult::TimedOut;
    if (!alertable || timeout_ticks == 0)
    {
        wr = IocpWait(port, &c, timeout_ticks);
        if (alertable && wr == IocpWaitResult::TimedOut)
        {
            if (thr.HasPendingApc())
                return kIocpRemoveUserApc;
            if (thr.TestAndClearAlert())
                return kIocpRemoveAlerted;
        }
    }
    else
    {
        wr = IocpWait(port, &c, 0);
        if (wr == IocpWaitResult::TimedOut)
        {
            if (thr.HasPendingApc())
                return kIocpRemoveUserApc;
            if (thr.TestAndClearAlert())
                return kIocpRemoveAlerted;
            u64 remaining = timeout_ticks;
            for (;;)
            {
                const u64 slice =
                    (timeout_ticks == kIocpTimeoutInfinite) ? u64{1} : ((remaining > 1) ? u64{1} : remaining);
                wr = IocpWait(port, &c, slice);
                if (wr != IocpWaitResult::TimedOut)
                    break;
                if (thr.HasPendingApc())
                    return kIocpRemoveUserApc;
                if (thr.TestAndClearAlert())
                    return kIocpRemoveAlerted;
                if (timeout_ticks != kIocpTimeoutInfinite)
                {
                    if (remaining <= slice)
                        break;
                    remaining -= slice;
                }
            }
        }
    }

    switch (wr)
    {
    case IocpWaitResult::TimedOut:
        return kIocpRemoveTimedOut;
    case IocpWaitResult::Closed:
        return kIocpRemoveAbandoned;
    case IocpWaitResult::Cancelled:
    case IocpWaitResult::Failed:
        return kIocpRemoveInvalid;
    case IocpWaitResult::Dequeued:
        break;
    }
    if (out_key != nullptr)
        *out_key = c.completion_key;
    if (out_ov != nullptr)
        *out_ov = c.overlapped_user_va;
    if (out_iosb != nullptr)
    {
        out_iosb[0] = static_cast<u64>(c.ntstatus);
        out_iosb[1] = c.bytes_transferred;
    }
    return kIocpRemoveDequeued;
}

// Mirrors `userland/libs/ntdll/ntdll_facades.c::NtRemoveIoCompletionEx`.
u32 SimulatedNtRemoveIoCompletionEx(IocpPort* port, ThreadAlertState& thr, OverlappedEntry64* entries, u32 count,
                                    u32* removed, const i64* timeout_100ns, u8 alertable)
{
    if (removed != nullptr)
        *removed = 0u;
    if (count == 0u || entries == nullptr || removed == nullptr)
        return kStatusInvalidParam;
    if (port == nullptr)
        return kStatusInvalidHandle;

    const u64 first_ms = HostNtdllIocpTimeoutMs(timeout_100ns, 0);
    const u64 first_arg = (alertable != 0) ? (kIocpRemoveFlagAlertable | first_ms) : first_ms;

    u64 key = 0;
    u64 ov = 0;
    u64 iosb[2] = {0, 0};
    const i64 rv = SimulatedSysIocpRemove(port, thr, &key, &ov, iosb, first_arg);
    if (rv == kIocpRemoveUserApc)
    {
        (void)thr.NtTestAlert();
        return kStatusUserApc;
    }
    if (rv == kIocpRemoveAlerted)
        return kStatusAlerted;
    if (rv == kIocpRemoveAbandoned)
        return kStatusAbandonedWait0;
    if (rv < 0)
        return kStatusInvalidHandle;
    if (rv == kIocpRemoveTimedOut)
    {
        if (alertable != 0)
        {
            const u32 st = thr.NtTestAlert();
            if (st == kStatusUserApc || st == kStatusAlerted)
                return st;
        }
        return kStatusTimeout;
    }

    entries[0] = OverlappedEntry64{key, ov, iosb[0], static_cast<u32>(iosb[1]), 0u};
    u32 filled = 1u;
    while (filled < count)
    {
        key = 0;
        ov = 0;
        iosb[0] = 0;
        iosb[1] = 0;
        if (SimulatedSysIocpRemove(port, thr, &key, &ov, iosb, 0ULL) != kIocpRemoveDequeued)
            break;
        entries[filled] = OverlappedEntry64{key, ov, iosb[0], static_cast<u32>(iosb[1]), 0u};
        ++filled;
    }
    *removed = filled;
    return kStatusSuccess;
}

// Mirrors `userland/libs/kernel32/kernel32_io.c::GetQueuedCompletionStatusEx`.
bool SimulatedGetQueuedCompletionStatusEx(IocpPort* port, ThreadAlertState& thr, OverlappedEntry64* entries, u32 count,
                                          u32* removed, u32 timeout_ms, bool alertable)
{
    if (removed != nullptr)
        *removed = 0u;
    if (entries == nullptr || removed == nullptr || count == 0u)
    {
        thr.last_error = kErrInvalidParam;
        return false;
    }
    if (port == nullptr)
    {
        thr.last_error = kErrInvalidHandle;
        return false;
    }

    u64 key = 0;
    u64 ov = 0;
    u64 iosb[2] = {0, 0};
    i64 rv = 0;
    if (alertable)
    {
        rv = SimulatedSysIocpRemove(port, thr, &key, &ov, iosb, 0ULL);
        if (rv == kIocpRemoveTimedOut)
        {
            const u32 st = thr.NtTestAlert();
            if (st == kStatusUserApc || st == kStatusAlerted)
            {
                thr.last_error = kWaitIoCompletion;
                return false;
            }
            if (timeout_ms != 0u)
            {
                rv = SimulatedSysIocpRemove(port, thr, &key, &ov, iosb, kIocpRemoveFlagAlertable | timeout_ms);
            }
        }
    }
    else
    {
        rv = SimulatedSysIocpRemove(port, thr, &key, &ov, iosb, timeout_ms);
    }

    if (rv == kIocpRemoveDequeued)
    {
        entries[0] = OverlappedEntry64{key, ov, iosb[0], static_cast<u32>(iosb[1]), 0u};
        u32 filled = 1u;
        while (filled < count)
        {
            key = 0;
            ov = 0;
            iosb[0] = 0;
            iosb[1] = 0;
            if (SimulatedSysIocpRemove(port, thr, &key, &ov, iosb, 0ULL) != kIocpRemoveDequeued)
                break;
            entries[filled] = OverlappedEntry64{key, ov, iosb[0], static_cast<u32>(iosb[1]), 0u};
            ++filled;
        }
        *removed = filled;
        return true;
    }
    if (rv == kIocpRemoveUserApc)
    {
        (void)thr.NtTestAlert();
        thr.last_error = kWaitIoCompletion;
        return false;
    }
    if (rv == kIocpRemoveAlerted)
    {
        thr.last_error = kWaitIoCompletion;
        return false;
    }
    if (rv == kIocpRemoveTimedOut)
    {
        if (alertable)
        {
            const u32 st = thr.NtTestAlert();
            if (st == kStatusUserApc || st == kStatusAlerted)
            {
                thr.last_error = kWaitIoCompletion;
                return false;
            }
        }
        thr.last_error = kWaitTimeout;
        return false;
    }
    if (rv == kIocpRemoveAbandoned)
    {
        thr.last_error = kErrAbandonedWait0;
        return false;
    }
    thr.last_error = kErrInvalidHandle;
    return false;
}

struct HostEvent
{
    std::mutex mu;
    std::condition_variable cv;
    bool signaled = false;

    void Set()
    {
        {
            std::lock_guard<std::mutex> lk(mu);
            signaled = true;
        }
        cv.notify_all();
    }

    u32 WaitEx(ThreadAlertState& thr, u32 timeout_ms, bool alertable)
    {
        if (alertable)
        {
            const u32 st = thr.NtTestAlert();
            if (st == kStatusUserApc || st == kStatusAlerted)
                return kWaitIoCompletion;
        }
        auto poll_once = [&](u32 slice_ms) -> u32
        {
            std::unique_lock<std::mutex> lk(mu);
            if (signaled)
                return kWaitObject0;
            if (slice_ms == 0u)
                return kWaitTimeout;
            if (cv.wait_for(lk, std::chrono::milliseconds(static_cast<std::int64_t>(slice_ms)),
                            [&]() { return signaled; }))
                return kWaitObject0;
            return kWaitTimeout;
        };
        if (!alertable || timeout_ms == 0u)
        {
            const u32 rv = poll_once(timeout_ms == kInfinite ? 200u : timeout_ms);
            if (alertable && rv == kWaitTimeout)
            {
                const u32 st = thr.NtTestAlert();
                if (st == kStatusUserApc || st == kStatusAlerted)
                    return kWaitIoCompletion;
            }
            return rv;
        }
        u32 remaining = timeout_ms;
        constexpr u32 kSlice = 5u;
        for (;;)
        {
            u32 chunk = kSlice;
            if (timeout_ms != kInfinite)
            {
                if (remaining == 0u)
                    return kWaitTimeout;
                if (remaining < kSlice)
                    chunk = remaining;
            }
            const u32 rv = poll_once(chunk);
            if (rv != kWaitTimeout)
                return rv;
            const u32 st = thr.NtTestAlert();
            if (st == kStatusUserApc || st == kStatusAlerted)
                return kWaitIoCompletion;
            if (timeout_ms != kInfinite)
                remaining = (remaining <= chunk) ? 0u : (remaining - chunk);
        }
    }
};

u32 MapNtStatusToDosError(u32 status)
{
    switch (status)
    {
    case kStatusSuccess:
        return 0u;
    case kStatusEndOfFile:
        return kErrHandleEof;
    case kStatusInvalidHandle:
        return kErrInvalidHandle;
    case kStatusInvalidParam:
        return kErrInvalidParam;
    default:
        return kErrGenFailure;
    }
}

// Mirrors `kernel32_io.c::GetOverlappedResultEx` & `kernel32_32_misc.c::GetOverlappedResultEx`.
bool SimulatedGetOverlappedResultEx(bool valid_file, Overlapped64* ov, u32* bytes_out, u32 timeout_ms, bool alertable,
                                    ThreadAlertState& thr, HostEvent* ev_table_entry, u64 ev_handle_token)
{
    if (ov == nullptr || bytes_out == nullptr)
    {
        thr.last_error = kErrInvalidParam;
        return false;
    }
    if (!valid_file)
    {
        thr.last_error = kErrInvalidHandle;
        return false;
    }

    u32 status = static_cast<u32>(ov->Internal.load(std::memory_order_acquire));
    if (status == kStatusPending)
    {
        const u64 clean_ev = ov->hEvent & ~1ULL;
        if (timeout_ms == 0u)
        {
            if (alertable)
            {
                const u32 st = thr.NtTestAlert();
                if (st == kStatusUserApc || st == kStatusAlerted)
                {
                    thr.last_error = kWaitIoCompletion;
                    return false;
                }
            }
            thr.last_error = kErrIoIncomplete;
            return false;
        }
        if (clean_ev != 0ULL)
        {
            if (ev_table_entry == nullptr || clean_ev != ev_handle_token)
            {
                thr.last_error = kErrInvalidHandle;
                return false;
            }
            const u32 w = ev_table_entry->WaitEx(thr, timeout_ms, alertable);
            if (w == kWaitIoCompletion)
            {
                thr.last_error = kWaitIoCompletion;
                return false;
            }
            if (w == kWaitTimeout)
            {
                thr.last_error = kWaitTimeout;
                return false;
            }
            if (w != kWaitObject0)
            {
                thr.last_error = kErrInvalidHandle;
                return false;
            }
            status = static_cast<u32>(ov->Internal.load(std::memory_order_acquire));
            if (status == kStatusPending)
            {
                thr.last_error = kErrIoIncomplete;
                return false;
            }
        }
        else
        {
            if (alertable)
            {
                const u32 st = thr.NtTestAlert();
                if (st == kStatusUserApc || st == kStatusAlerted)
                {
                    thr.last_error = kWaitIoCompletion;
                    return false;
                }
            }
            thr.last_error = kErrIoIncomplete;
            return false;
        }
    }

    *bytes_out = static_cast<u32>(ov->InternalHigh.load(std::memory_order_acquire));
    if (status == kStatusSuccess)
        return true;
    thr.last_error = MapNtStatusToDosError(status);
    return false;
}

} // namespace gqcsex_harness

void TestNtRemoveAndGetQueuedCompletionStatusExContracts()
{
    using namespace gqcsex_harness;

    IocpPort port{};
    IocpInit(&port);
    ThreadAlertState thr{};

    OverlappedEntry64 entries[8]{};
    u32 removed = 99u;

    // 1. Parameter validation (both Win32 and NT).
    EXPECT_FALSE(SimulatedGetQueuedCompletionStatusEx(&port, thr, nullptr, 4u, &removed, 0u, false));
    EXPECT_EQ(removed, 0u);
    EXPECT_EQ(thr.last_error, kErrInvalidParam);

    EXPECT_FALSE(SimulatedGetQueuedCompletionStatusEx(&port, thr, entries, 4u, nullptr, 0u, false));
    EXPECT_EQ(thr.last_error, kErrInvalidParam);

    removed = 77u;
    EXPECT_FALSE(SimulatedGetQueuedCompletionStatusEx(&port, thr, entries, 0u, &removed, 0u, false));
    EXPECT_EQ(removed, 0u);
    EXPECT_EQ(thr.last_error, kErrInvalidParam);

    EXPECT_EQ(SimulatedNtRemoveIoCompletionEx(&port, thr, nullptr, 4u, &removed, nullptr, 0u), kStatusInvalidParam);
    EXPECT_EQ(SimulatedNtRemoveIoCompletionEx(&port, thr, entries, 0u, &removed, nullptr, 0u), kStatusInvalidParam);
    EXPECT_EQ(SimulatedNtRemoveIoCompletionEx(&port, thr, entries, 4u, nullptr, nullptr, 0u), kStatusInvalidParam);

    // 2. Invalid handle with pending APC & fAlertable=TRUE MUST fail handle check
    //    WITHOUT firing the queued APC!
    thr.QueueApc(0xAA01ULL);
    EXPECT_FALSE(SimulatedGetQueuedCompletionStatusEx(nullptr, thr, entries, 4u, &removed, 0u, true));
    EXPECT_EQ(thr.last_error, kErrInvalidHandle);
    EXPECT_EQ(thr.executed_apcs.size(), 0u);
    EXPECT_EQ(SimulatedNtRemoveIoCompletionEx(nullptr, thr, entries, 4u, &removed, nullptr, 1u), kStatusInvalidHandle);
    EXPECT_EQ(thr.executed_apcs.size(), 0u);

    // 3. Non-alertable wait on empty port leaves APC untouched and reports WAIT_TIMEOUT.
    EXPECT_FALSE(SimulatedGetQueuedCompletionStatusEx(&port, thr, entries, 4u, &removed, 0u, false));
    EXPECT_EQ(removed, 0u);
    EXPECT_EQ(thr.last_error, kWaitTimeout);
    EXPECT_EQ(thr.executed_apcs.size(), 0u);

    // 4. Alertable wait on empty port drains APC and reports WAIT_IO_COMPLETION (0xC0).
    EXPECT_FALSE(SimulatedGetQueuedCompletionStatusEx(&port, thr, entries, 4u, &removed, 0u, true));
    EXPECT_EQ(removed, 0u);
    EXPECT_EQ(thr.last_error, kWaitIoCompletion);
    EXPECT_EQ(thr.executed_apcs.size(), 1u);
    EXPECT_EQ(thr.executed_apcs[0], 0xAA01ULL);

    // 5. NtRemoveIoCompletionEx alertable STATUS_USER_APC & STATUS_ALERTED.
    const i64 zero_to = 0;
    thr.QueueApc(0xAA02ULL);
    EXPECT_EQ(SimulatedNtRemoveIoCompletionEx(&port, thr, entries, 4u, &removed, &zero_to, 1u), kStatusUserApc);
    EXPECT_EQ(removed, 0u);
    EXPECT_EQ(thr.executed_apcs.size(), 2u);
    EXPECT_EQ(thr.executed_apcs[1], 0xAA02ULL);

    thr.Alert();
    EXPECT_EQ(SimulatedNtRemoveIoCompletionEx(&port, thr, entries, 4u, &removed, &zero_to, 1u), kStatusAlerted);
    EXPECT_EQ(removed, 0u);
    EXPECT_EQ(SimulatedNtRemoveIoCompletionEx(&port, thr, entries, 4u, &removed, &zero_to, 1u), kStatusTimeout);

    // 6. Batch drain FIFO order including non-zero per-entry Internal NTSTATUS
    //    (GetQueuedCompletionStatusEx returns TRUE with all entries intact!).
    for (u32 i = 0; i < 5u; ++i)
    {
        IocpCompletion c{};
        c.completion_key = 0x500ULL + i;
        c.overlapped_user_va = 0x80000ULL + i * 32ULL;
        c.bytes_transferred = 128ULL + i;
        c.ntstatus = (i == 1u) ? kStatusEndOfFile : kStatusSuccess;
        EXPECT_TRUE(IocpTryPost(&port, c));
    }

    EXPECT_TRUE(SimulatedGetQueuedCompletionStatusEx(&port, thr, entries, 3u, &removed, 0u, false));
    EXPECT_EQ(removed, 3u);
    EXPECT_EQ(entries[0].lpCompletionKey, 0x500ULL);
    EXPECT_EQ(entries[0].Internal, kStatusSuccess);
    EXPECT_EQ(entries[1].lpCompletionKey, 0x501ULL);
    EXPECT_EQ(entries[1].Internal, kStatusEndOfFile);
    EXPECT_EQ(entries[1].dwNumberOfBytesTransferred, 129u);
    EXPECT_EQ(entries[2].lpCompletionKey, 0x502ULL);
    EXPECT_EQ(entries[2].lpOverlapped, 0x80040ULL);

    // Remaining 2 drained cleanly by NtRemoveIoCompletionEx with count=8.
    EXPECT_EQ(SimulatedNtRemoveIoCompletionEx(&port, thr, entries, 8u, &removed, &zero_to, 0u), kStatusSuccess);
    EXPECT_EQ(removed, 2u);
    EXPECT_EQ(entries[0].lpCompletionKey, 0x503ULL);
    EXPECT_EQ(entries[1].lpCompletionKey, 0x504ULL);

    // Empty now -> WAIT_TIMEOUT.
    EXPECT_FALSE(SimulatedGetQueuedCompletionStatusEx(&port, thr, entries, 4u, &removed, 0u, false));
    EXPECT_EQ(removed, 0u);
    EXPECT_EQ(thr.last_error, kWaitTimeout);

    // 7. Cross-thread peer APC breaks an INFINITE alertable GetQueuedCompletionStatusEx.
    std::thread peer_apc(
        [&]()
        {
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
            thr.QueueApc(0xBB99ULL);
        });
    EXPECT_FALSE(SimulatedGetQueuedCompletionStatusEx(&port, thr, entries, 4u, &removed, kInfinite, true));
    peer_apc.join();
    EXPECT_EQ(removed, 0u);
    EXPECT_EQ(thr.last_error, kWaitIoCompletion);
    EXPECT_EQ(thr.executed_apcs.back(), 0xBB99ULL);

    // 8. Cross-thread port close breaks an INFINITE wait with ERROR_ABANDONED_WAIT_0.
    std::thread peer_close(
        [&]()
        {
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
            IocpClose(&port);
        });
    EXPECT_FALSE(SimulatedGetQueuedCompletionStatusEx(&port, thr, entries, 4u, &removed, kInfinite, false));
    peer_close.join();
    EXPECT_EQ(removed, 0u);
    EXPECT_EQ(thr.last_error, kErrAbandonedWait0);

    // Closed port also surfaces STATUS_ABANDONED_WAIT_0 on NtRemoveIoCompletionEx.
    EXPECT_EQ(SimulatedNtRemoveIoCompletionEx(&port, thr, entries, 4u, &removed, &zero_to, 0u), kStatusAbandonedWait0);
}

void TestGetOverlappedResultExTransitions()
{
    using namespace gqcsex_harness;

    ThreadAlertState thr{};
    HostEvent ev{};
    constexpr u64 kEvToken = 0x00001300ULL;

    // 1. Validation & LastError preservation on STATUS_SUCCESS.
    Overlapped64 ov{};
    ov.Internal.store(kStatusSuccess, std::memory_order_release);
    ov.InternalHigh.store(64ULL, std::memory_order_release);
    u32 bytes = 0xDEADBEEFu;

    EXPECT_FALSE(SimulatedGetOverlappedResultEx(true, nullptr, &bytes, 0u, false, thr, &ev, kEvToken));
    EXPECT_EQ(thr.last_error, kErrInvalidParam);
    EXPECT_EQ(bytes, 0xDEADBEEFu);

    EXPECT_FALSE(SimulatedGetOverlappedResultEx(true, &ov, nullptr, 0u, false, thr, &ev, kEvToken));
    EXPECT_EQ(thr.last_error, kErrInvalidParam);

    EXPECT_FALSE(SimulatedGetOverlappedResultEx(false, &ov, &bytes, 0u, false, thr, &ev, kEvToken));
    EXPECT_EQ(thr.last_error, kErrInvalidHandle);
    EXPECT_EQ(bytes, 0xDEADBEEFu);

    thr.last_error = 0x2468u;
    EXPECT_TRUE(SimulatedGetOverlappedResultEx(true, &ov, &bytes, 0u, false, thr, &ev, kEvToken));
    EXPECT_EQ(bytes, 64u);
    EXPECT_EQ(thr.last_error, 0x2468u); // MUST NOT clobber unrelated LastError!

    // 2. Terminal failure translates NTSTATUS and still writes transferred bytes.
    ov.Internal.store(kStatusEndOfFile, std::memory_order_release);
    ov.InternalHigh.store(12ULL, std::memory_order_release);
    EXPECT_FALSE(SimulatedGetOverlappedResultEx(true, &ov, &bytes, 0u, false, thr, &ev, kEvToken));
    EXPECT_EQ(bytes, 12u);
    EXPECT_EQ(thr.last_error, kErrHandleEof);

    ov.Internal.store(kStatusUnsuccessful, std::memory_order_release);
    ov.InternalHigh.store(7ULL, std::memory_order_release);
    EXPECT_FALSE(SimulatedGetOverlappedResultEx(true, &ov, &bytes, 0u, false, thr, &ev, kEvToken));
    EXPECT_EQ(bytes, 7u);
    EXPECT_EQ(thr.last_error, kErrGenFailure);

    // 3. Pending with hEvent == NULL: preserves iocp_overlapped_smoke contract
    //    (ERROR_IO_INCOMPLETE when no APC), and fires WAIT_IO_COMPLETION when APC queued.
    Overlapped64 pending{};
    pending.Internal.store(kStatusPending, std::memory_order_release);
    pending.InternalHigh.store(0x1234ULL, std::memory_order_release);
    pending.hEvent = 0ULL;
    bytes = 0x5A5A5A5Au;
    EXPECT_FALSE(SimulatedGetOverlappedResultEx(true, &pending, &bytes, 1u, true, thr, &ev, kEvToken));
    EXPECT_EQ(thr.last_error, kErrIoIncomplete);
    EXPECT_EQ(bytes, 0x5A5A5A5Au);

    thr.QueueApc(0xCC01ULL);
    EXPECT_FALSE(SimulatedGetOverlappedResultEx(true, &pending, &bytes, 0u, true, thr, &ev, kEvToken));
    EXPECT_EQ(thr.last_error, kWaitIoCompletion);
    EXPECT_EQ(thr.executed_apcs.back(), 0xCC01ULL);

    // 4. Pending with hEvent != NULL (with bit-0 IOCP suppression flag set!):
    //    timeout elapses -> WAIT_TIMEOUT (258).
    pending.hEvent = kEvToken | 1ULL;
    EXPECT_FALSE(SimulatedGetOverlappedResultEx(true, &pending, &bytes, 10u, false, thr, &ev, kEvToken));
    EXPECT_EQ(thr.last_error, kWaitTimeout);
    EXPECT_EQ(bytes, 0x5A5A5A5Au);

    // 5. Pending with hEvent != NULL + bAlertable=TRUE: peer APC wakes wait with WAIT_IO_COMPLETION.
    std::thread peer_ov_apc(
        [&]()
        {
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
            thr.QueueApc(0xCC02ULL);
        });
    EXPECT_FALSE(SimulatedGetOverlappedResultEx(true, &pending, &bytes, kInfinite, true, thr, &ev, kEvToken));
    peer_ov_apc.join();
    EXPECT_EQ(thr.last_error, kWaitIoCompletion);
    EXPECT_EQ(thr.executed_apcs.back(), 0xCC02ULL);

    // 6. Pending with hEvent != NULL: peer completes I/O + signals event -> TRUE with updated bytes!
    std::thread peer_complete(
        [&]()
        {
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
            pending.InternalHigh.store(512ULL, std::memory_order_release);
            pending.Internal.store(kStatusSuccess, std::memory_order_release);
            ev.Set();
        });
    thr.last_error = 0x1357u;
    EXPECT_TRUE(SimulatedGetOverlappedResultEx(true, &pending, &bytes, kInfinite, false, thr, &ev, kEvToken));
    peer_complete.join();
    EXPECT_EQ(bytes, 512u);
    EXPECT_EQ(thr.last_error, 0x1357u);
}

} // namespace

// Configurable ring capacity (IocpCreateWithCapacity) + IocpPost's distinct
// Full result: a heap ring larger than the inline 32 slots wraps correctly,
// refuses exactly at its capacity with Full (counted), and a smaller ring
// refuses early. ASan checks the heap ring bounds and its release.
void TestIocpConfigurableCapacityAndFullResult()
{
    using duetos::ipc::IocpCreateWithCapacity;
    using duetos::ipc::IocpEffectiveCapacity;
    using duetos::ipc::IocpPost;
    using duetos::ipc::IocpPostResult;

    EXPECT_FALSE(IocpCreateWithCapacity(IocpPort::kMaxCapacity + 1u).has_value());

    auto big_r = IocpCreateWithCapacity(100u);
    EXPECT_TRUE(big_r.has_value());
    if (!big_r.has_value())
        return;
    IocpPort* big = big_r.value();
    EXPECT_EQ(IocpEffectiveCapacity(big), 100u);
    EXPECT_TRUE(big->ext_slots != nullptr);
    // Three laps of partial fill/drain so head/tail wrap at 100, not 32.
    u64 next_post = 0;
    u64 next_pop = 0;
    for (u32 lap = 0; lap < 3u; ++lap)
    {
        for (u32 i = 0; i < 70u; ++i)
        {
            IocpCompletion c{};
            c.completion_key = next_post++;
            EXPECT_TRUE(IocpPost(big, c) == IocpPostResult::Posted);
        }
        for (u32 i = 0; i < 70u; ++i)
        {
            IocpCompletion c{};
            EXPECT_TRUE(IocpTryPop(big, &c));
            EXPECT_EQ(c.completion_key, next_pop);
            ++next_pop;
        }
    }
    for (u32 i = 0; i < 100u; ++i)
    {
        IocpCompletion c{};
        c.completion_key = i;
        EXPECT_TRUE(IocpPost(big, c) == IocpPostResult::Posted);
    }
    IocpCompletion extra{};
    EXPECT_TRUE(IocpPost(big, extra) == IocpPostResult::Full);
    EXPECT_FALSE(IocpTryPost(big, extra));
    EXPECT_EQ(big->full_rejects, 2u);
    EXPECT_EQ(big->count, 100u);
    IocpCompletion drained[100]{};
    EXPECT_EQ(IocpTryDequeueBatch(big, drained, 100u), 100u);
    EXPECT_EQ(drained[99].completion_key, 99u);
    IocpClose(big);
    EXPECT_TRUE(IocpPost(big, extra) == IocpPostResult::Closed);
    duetos::ipc::KObjectRelease(&big->base); // frees ext ring + port

    auto small_r = IocpCreateWithCapacity(4u);
    EXPECT_TRUE(small_r.has_value());
    if (!small_r.has_value())
        return;
    IocpPort* small = small_r.value();
    EXPECT_EQ(IocpEffectiveCapacity(small), 4u);
    EXPECT_TRUE(small->ext_slots == nullptr);
    for (u32 i = 0; i < 4u; ++i)
        EXPECT_TRUE(IocpPost(small, extra) == IocpPostResult::Posted);
    EXPECT_TRUE(IocpPost(small, extra) == IocpPostResult::Full);
    duetos::ipc::KObjectRelease(&small->base);

    auto def_r = IocpCreateWithCapacity(0u);
    EXPECT_TRUE(def_r.has_value());
    if (def_r.has_value())
    {
        EXPECT_EQ(IocpEffectiveCapacity(def_r.value()), IocpPort::kCapacity);
        duetos::ipc::KObjectRelease(&def_r.value()->base);
    }
    EXPECT_TRUE(IocpPost(nullptr, extra) == IocpPostResult::Invalid);
}

int main()
{
    TestIocpTryDequeueBatchAndMultiWaiterClose();
    TestIocpConfigurableCapacityAndFullResult();
    TestTimeoutRoundingAndAlertableEncoding();
    TestNtRemoveAndGetQueuedCompletionStatusExContracts();
    TestGetOverlappedResultExTransitions();
    return ::duetos_host_test::finish_main("test_win32_gqcsex_wave23");
}
