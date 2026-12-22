/*
 * Hosted tests: a Win32 call on a pipe handle belongs to the named-pipe session
 * in which the program made it, also when it has to wait for the handle's own
 * lock, or copy its bytes in, before it gets to the pipe pool.
 *
 * Compiled verbatim: kernel/ipc/pipe_pool.cpp. Extracted verbatim from
 * kernel/fs/file_route.cpp: HandleSlotGuard, HandleOperation, the pipe branches
 * of the read and the write, PipeFlushForProcess; from
 * kernel/subsystems/win32/file_syscall.cpp: DoFileWrite.
 *
 * The rows stand for a child that inherited the server's end. The test itself is
 * the server, which disconnects through its own row, and the clients.
 *
 * Every wait has a deadline: a regression reports a FAIL and still exits.
 */

#include "host_test_helper.h"

#include "arch/x86_64/traps.h"
#include "fs/file_route.h"
#include "ipc/pipe_pool.h"
#include "proc/process.h"
#include "util/nospec.h"

#include <atomic>
#include <chrono>
#include <cstring>
#include <functional>
#include <mutex>
#include <thread>
#include <vector>

using namespace duetos;
using namespace duetos::ipc;

namespace
{

core::Process g_child{};
std::mutex g_spin; // stands for every spinlock of the extracted code
std::mutex g_row_locks[core::Process::kWin32HandleCap];
std::atomic<u32> g_row_waiters{0};
std::function<void()> g_copy_in_hook;

std::mutex& RowLockOf(const sched::Mutex* m)
{
    return g_row_locks[m - g_child.win32_file_operation_locks];
}

} // namespace

namespace duetos::sched
{
void MutexLock(Mutex* m)
{
    std::mutex& lock = RowLockOf(m);
    if (lock.try_lock())
        return;
    g_row_waiters.fetch_add(1, std::memory_order_acq_rel);
    lock.lock();
    g_row_waiters.fetch_sub(1, std::memory_order_acq_rel);
}
void MutexUnlock(Mutex* m)
{
    RowLockOf(m).unlock();
}
} // namespace duetos::sched

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    g_spin.lock();
    return IrqFlags{};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_spin.unlock();
}
} // namespace duetos::sync

namespace duetos::mm
{
bool CopyToUser(void* dst, const void* src, u64 len)
{
    std::memcpy(dst, src, static_cast<std::size_t>(len));
    return true;
}
bool CopyFromUser(void* dst, const void* src, u64 len)
{
    if (g_copy_in_hook)
        g_copy_in_hook();
    std::memcpy(dst, src, static_cast<std::size_t>(len));
    return true;
}
} // namespace duetos::mm

namespace duetos::core
{
Process* CurrentProcess()
{
    return &g_child;
}
#include "wps_encode_handle.inc"
#include "wps_decode_handle.inc"
} // namespace duetos::core

namespace duetos::fs::routing
{

namespace
{

void CopyDirEntry(fat32::DirEntry& dst, const fat32::DirEntry& src)
{
    dst = src;
}

#include "wps_is_live_file_kind.inc"
#include "wps_slot_guard.inc"
#include "wps_operation.inc"

// ReadForProcess / WriteForProcessSyscall with a pipe behind the handle. `start`
// is whatever else the syscall layer passes on.
u64 RouteRead(core::Process* proc, u64 handle, void* dst, u64 len)
{
    HandleOperation operation(proc, handle);
    if (!operation.IsValid())
        return u64(-1);
    const core::Process::Win32FileHandle h = operation.Snapshot();
    void* const user_dst = nullptr;
#include "wps_pipe_read.inc"
}

template <typename... Start>
u64 RouteWrite(core::Process* proc, u64 handle, const void* src, u64 len, const Start&... start)
{
    HandleOperation operation(proc, handle, &start...);
    if (!operation.IsValid())
        return u64(-1);
    const core::Process::Win32FileHandle h = operation.Snapshot();
#include "wps_pipe_write.inc"
}

} // namespace

#include "wps_call_start.inc"
#include "wps_pipe_flush.inc"

} // namespace duetos::fs::routing

namespace duetos::subsystems::win32
{
#undef KDBG_3V
#define KDBG_3V(...) ((void)0)
#define WriteForProcessSyscall RouteWrite
#include "wps_do_file_write.inc"
#undef WriteForProcessSyscall
} // namespace duetos::subsystems::win32

namespace
{

using fs::routing::PipeFlushForProcess;
using fs::routing::RouteRead;
using fs::routing::RouteWrite;

constexpr auto kDeadline = std::chrono::seconds(2);
constexpr u32 kRow = 3;
constexpr u64 kFailed = u64(-1);

bool WaitUntil(const std::function<bool()>& ready)
{
    const auto until = std::chrono::steady_clock::now() + kDeadline;
    while (!ready())
    {
        if (std::chrono::steady_clock::now() > until)
            return false;
        std::this_thread::yield();
    }
    return true;
}

// Ends the threads also when one of them hangs: that is a FAIL, not a timeout.
struct Workers
{
    std::vector<std::thread> threads;
    std::atomic<u32> done{0};

    void Start(const std::function<void()>& body)
    {
        threads.emplace_back(
            [this, body]()
            {
                body();
                done.fetch_add(1, std::memory_order_acq_rel);
            });
    }
    void Join()
    {
        const bool ended = WaitUntil([this]() { return done.load(std::memory_order_acquire) == threads.size(); });
        EXPECT_TRUE(ended);
        if (!ended)
            PipePoolHostCancelWaiters();
        for (std::thread& t : threads)
            t.join();
        PipePoolHostClearCancel();
    }
};

// A named pipe whose server end the child holds in row kRow.
struct InheritedEnd
{
    u32 slot = 0;
    u64 handle = 0;
    bool writes;

    explicit InheritedEnd(bool server_writes) : writes(server_writes)
    {
        PipePoolHostReset();
        const i32 idx = PipeAlloc();
        EXPECT_TRUE(idx >= 0);
        slot = static_cast<u32>(idx);
        PipeListen(slot, server_writes);
        EXPECT_TRUE(server_writes ? PipeRetainWrite(slot) : PipeRetainRead(slot));
        core::Process::Win32FileHandle& row = g_child.win32_handles[kRow];
        const u64 generation = row.generation + 1;
        row = {};
        row.generation = generation;
        row.kind = core::Process::FsBackingKind::Pipe;
        row.pipe_pool_idx = slot;
        row.pipe_is_write_end = server_writes;
        row.named_pipe_registry_slot = -1;
        handle = core::EncodeWin32FileHandle({kRow, 0, generation});
        EXPECT_TRUE(handle != 0);
    }
    InheritedEnd(const InheritedEnd&) = delete;
    InheritedEnd& operator=(const InheritedEnd&) = delete;
    ~InheritedEnd()
    {
        for (u32 i = 0; i < 2; ++i) // the server's reference and the child's
            Release(slot);
        PipeUnlisten(slot);
        EXPECT_EQ(PipePoolHostLiveCount(), 0u);
    }

    void Release(u32 idx) const { writes ? PipeReleaseWrite(idx) : PipeReleaseRead(idx); }
    void ReleaseClient(u32 idx) const { writes ? PipeReleaseRead(idx) : PipeReleaseWrite(idx); }

    [[nodiscard]] u32 Connect() const
    {
        u32 client = 0;
        EXPECT_TRUE(PipeConnect(slot, &client) == PipeConnectResult::Connected);
        return client;
    }
    // The next client comes at once, or after the parked calls had time to look.
    [[nodiscard]] u32 NextClient(bool at_once) const
    {
        PipeDisconnect(slot);
        if (!at_once)
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        return Connect();
    }
};

bool RowHasWaiter()
{
    return WaitUntil([]() { return g_row_waiters.load(std::memory_order_acquire) != 0; });
}

// One thread is parked in the pool with the handle's lock, a second one waits
// for that lock. The disconnect ends both writes.
void TestQueuedWriteEndsWithTheSession()
{
    const InheritedEnd end(/*server_writes=*/true);
    const std::vector<u8> bytes(kPipeBufBytes, 0x31);
    const u64 sizes[3] = {1, 15, kPipeBufBytes};
    u32 parked_ok = 0;
    u32 queued_ok = 0;
    u32 leaked = 0;
    for (u32 round = 0; round < 60; ++round)
    {
        const u32 first = end.Connect();
        EXPECT_EQ(PipeWriteKernel(end.slot, bytes.data(), bytes.size()), static_cast<i64>(kPipeBufBytes));
        u64 put[2] = {0, 0};
        Workers workers;
        workers.Start([&]() { put[0] = RouteWrite(&g_child, end.handle, bytes.data(), sizes[round % 3]); });
        EXPECT_TRUE(WaitUntil([&]() { return PipePoolHostWaiterCount(end.slot, false) == 1; }));
        workers.Start([&]() { put[1] = RouteWrite(&g_child, end.handle, bytes.data(), sizes[round % 3]); });
        EXPECT_TRUE(RowHasWaiter());
        const u32 second = end.NextClient(round % 2 == 0);
        workers.Join();
        parked_ok += put[0] == kFailed ? 0u : 1u;
        queued_ok += put[1] == kFailed ? 0u : 1u;
        leaked += PipeBytesReady(second) == 0 ? 0u : 1u;
        end.ReleaseClient(first);
        end.ReleaseClient(second);
        PipeDisconnect(end.slot);
    }
    EXPECT_EQ(parked_ok, 0u);
    EXPECT_EQ(queued_ok, 0u);
    EXPECT_EQ(leaked, 0u);
    // A call that starts now belongs to the client that is there now.
    const u32 last = end.Connect();
    EXPECT_EQ(RouteWrite(&g_child, end.handle, bytes.data(), 3), 3u);
    EXPECT_EQ(PipeBytesReady(last), 3u);
    end.ReleaseClient(last);
}

// The same for reads: the next client's bytes stay in the pipe.
void TestQueuedReadEndsWithTheSession()
{
    const InheritedEnd end(/*server_writes=*/false);
    const u8 text[4] = {'n', 'e', 'x', 't'};
    u32 not_ended = 0;
    u32 taken = 0;
    for (u32 round = 0; round < 60; ++round)
    {
        const u32 first = end.Connect();
        u8 got[2][8] = {};
        u64 n[2] = {9, 9};
        Workers workers;
        workers.Start([&]() { n[0] = RouteRead(&g_child, end.handle, got[0], sizeof(got[0])); });
        EXPECT_TRUE(WaitUntil([&]() { return PipePoolHostWaiterCount(end.slot, true) == 1; }));
        workers.Start([&]() { n[1] = RouteRead(&g_child, end.handle, got[1], sizeof(got[1])); });
        EXPECT_TRUE(RowHasWaiter());
        const u32 second = end.NextClient(round % 2 == 0);
        EXPECT_EQ(PipeWriteKernel(second, text, sizeof(text)), 4);
        workers.Join();
        not_ended += (n[0] == 0 && n[1] == 0) ? 0u : 1u;
        taken += PipeBytesReady(end.slot) == sizeof(text) ? 0u : 1u;
        end.ReleaseClient(first);
        end.ReleaseClient(second);
        PipeDisconnect(end.slot);
    }
    EXPECT_EQ(not_ended, 0u);
    EXPECT_EQ(taken, 0u);
    const u32 last = end.Connect();
    EXPECT_EQ(PipeWriteKernel(last, text, sizeof(text)), 4);
    u8 got[8] = {};
    EXPECT_EQ(RouteRead(&g_child, end.handle, got, sizeof(got)), 4u);
    end.ReleaseClient(last);
}

// A flush that waits for the handle's lock answers for the bytes that were in
// the pipe when it was called. `read` of them are read before the disconnect.
void TestQueuedFlushKnowsItsBytes()
{
    const struct
    {
        u64 written;
        u64 read;
        bool next_session_has_bytes;
        i64 expected;
    } cases[] = {
        {5, 0, false, kPipeErrBrokenPipe},
        {5, 4, false, kPipeErrBrokenPipe},
        {5, 5, false, 0},
        {0, 0, false, 0},
        {5, 4, true, kPipeErrBrokenPipe},
        {5, 5, true, 0},
        {0, 0, true, 0},
    };
    const u8 text[8] = {'r', 'e', 'p', 'l', 'y'};
    for (const auto& c : cases)
    {
        const InheritedEnd end(/*server_writes=*/true);
        const u32 first = end.Connect();
        if (c.written != 0)
            EXPECT_EQ(PipeWriteKernel(end.slot, text, c.written), static_cast<i64>(c.written));
        sched::MutexLock(&g_child.win32_file_operation_locks[kRow]);
        i64 result = -999;
        Workers workers;
        workers.Start([&]() { result = PipeFlushForProcess(&g_child, end.handle); });
        EXPECT_TRUE(RowHasWaiter());
        u8 got[8];
        if (c.read != 0)
            EXPECT_EQ(PipeReadKernel(first, got, c.read), static_cast<i64>(c.read));
        const u32 second = end.NextClient(true);
        if (c.next_session_has_bytes)
            EXPECT_EQ(PipeWriteKernel(end.slot, text, sizeof(text)), 8);
        sched::MutexUnlock(&g_child.win32_file_operation_locks[kRow]);
        workers.Join();
        EXPECT_EQ(result, c.expected);
        end.ReleaseClient(first);
        end.ReleaseClient(second);
    }
}

// SYS_FILE_WRITE copies the program's bytes in before it touches the handle, and
// that copy can sleep.
void TestSessionEndsInTheCopyIn()
{
    const InheritedEnd end(/*server_writes=*/true);
    const u32 first = end.Connect();
    u32 second = 0;
    u8 text[4] = {'o', 'l', 'd', '!'};
    arch::TrapFrame frame{};
    const auto write = [&]()
    {
        frame.rdi = end.handle;
        frame.rsi = static_cast<u64>(reinterpret_cast<uptr>(text));
        frame.rdx = sizeof(text);
        subsystems::win32::DoFileWrite(&frame);
        return frame.rax;
    };
    EXPECT_EQ(write(), 4u);
    EXPECT_EQ(PipeBytesReady(first), 4u);
    g_copy_in_hook = [&]() { second = end.NextClient(true); };
    EXPECT_EQ(write(), kFailed);
    g_copy_in_hook = nullptr;
    EXPECT_EQ(PipeBytesReady(second), 0u);
    EXPECT_EQ(write(), 4u);
    EXPECT_EQ(PipeBytesReady(second), 4u);
    end.ReleaseClient(first);
    end.ReleaseClient(second);
}

// The handle is closed, and its row used again, while a write waits for its lock.
void TestClosedWhileQueued()
{
    const InheritedEnd end(/*server_writes=*/true);
    const u32 client = end.Connect();
    const u8 text[4] = {'l', 'a', 't', 'e'};
    sched::MutexLock(&g_child.win32_file_operation_locks[kRow]);
    u64 put = 0;
    Workers workers;
    workers.Start([&]() { put = RouteWrite(&g_child, end.handle, text, sizeof(text)); });
    EXPECT_TRUE(RowHasWaiter());
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_child.win32_file_lock);
    ++g_child.win32_handles[kRow].generation;
    sync::SpinLockRelease(g_child.win32_file_lock, flags);
    sched::MutexUnlock(&g_child.win32_file_operation_locks[kRow]);
    workers.Join();
    EXPECT_EQ(put, kFailed);
    EXPECT_EQ(PipeBytesReady(client), 0u);
    end.ReleaseClient(client);
}

} // namespace

int main()
{
    TestQueuedWriteEndsWithTheSession();
    TestQueuedReadEndsWithTheSession();
    TestQueuedFlushKnowsItsBytes();
    TestSessionEndsInTheCopyIn();
    TestClosedWhileQueued();
    PipePoolHostReset();
    return duetos_host_test::finish_main("win32_pipe_sessions");
}
