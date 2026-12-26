/*
 * Hosted tests: a Win32 call on a pipe handle belongs to the named-pipe session
 * in which the program made it, also when it has to wait for the handle's own
 * lock, or copy its bytes in, before it gets to the pipe pool, and also when the
 * DLL asks the kernel about the handle first.
 *
 * Compiled verbatim: kernel/ipc/pipe_pool.cpp. Extracted verbatim from
 * kernel/fs/file_route.cpp: HandleSlotGuard, HandleOperation, the read and the
 * write up to the end of their pipe branch, the state, size and seek calls,
 * PipeFlushForProcess; from
 * kernel/subsystems/win32/file_syscall.cpp: DoFileWrite.
 *
 * The rows stand for a child that inherited the server's end. The test itself is
 * the server, which disconnects through its own row, and the clients.
 *
 * Every wait has a deadline: a regression reports a FAIL and still exits.
 */

#include "host_test_helper.h"

#include "arch/x86_64/traps.h"
#include "drivers/tty/devpts.h"
#include "fs/file_route.h"
#include "fs/win32_fat32_holds.h"
#include "fs/win32_file_access.h"
#include "ipc/pipe_pool.h"
#include "proc/process.h"
#include "util/nospec.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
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
std::function<void()> g_spin_hook; // runs once, after the next spinlock release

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
    if (g_spin_hook)
    {
        const std::function<void()> hook = std::move(g_spin_hook);
        g_spin_hook = nullptr;
        hook();
    }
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
bool ProbeUserWriteRange(const void*, u64)
{
    return true;
}
} // namespace duetos::mm

namespace duetos::core
{
Process* CurrentProcess()
{
    return &g_child;
}
bool ProcessHasCap(const Process*, Cap)
{
    return false; // a least-privilege child, which may still use its pipes
}
u64 RecordSandboxDenial(Cap)
{
    return 0;
}
[[noreturn]] void Panic(const char*, const char* message)
{
    std::fprintf(stderr, "kernel panic: %s\n", message);
    std::abort();
}
#include "wps_encode_handle.inc"
#include "wps_decode_handle.inc"
#include "wps_reserve_handle.inc"
#include "wps_publish_handle.inc"
#include "wps_abort_handle.inc"
#include "wps_detach_handle.inc"
} // namespace duetos::core

// A FAT32 row holds its file while it is open (fs/win32_fat32_holds.h).
namespace
{
int g_fat32_holds = 0;
bool g_fat32_holds_full = false;
int g_devpts_refs = 0;
} // namespace
namespace duetos::fs
{
bool Win32Fat32HoldAcquire(u64, u64, u32)
{
    if (g_fat32_holds_full)
        return false;
    ++g_fat32_holds;
    return true;
}
void Win32Fat32HoldRelease(u64, u64, u32)
{
    --g_fat32_holds;
}
} // namespace duetos::fs
namespace duetos::drivers::tty
{
bool DevPtsNativeDup(DevPtsHandle)
{
    ++g_devpts_refs;
    return true;
}
bool DevPtsNativeClose(DevPtsHandle)
{
    --g_devpts_refs;
    return true;
}
} // namespace duetos::drivers::tty

namespace duetos::fs::routing
{

namespace
{

void CopyDirEntry(fat32::DirEntry& dst, const fat32::DirEntry& src)
{
    dst = src;
}

#include "wps_is_live_file_kind.inc"
#include "wps_live_row_kind.inc"
#include "wps_is_stream_handle.inc"
#include "wps_slot_guard.inc"
#include "wps_operation.inc"

u64 HandleSize(const core::Process::Win32FileHandle&)
{
    return 0;
}
#include "wps_seek_position.inc"
#include "wps_devpts_handle_of.inc"

} // namespace

#include "wps_call_start.inc"
#include "wps_pipe_flush.inc"
#include "wps_stream_state.inc"
#include "wps_seek.inc"
#include "wps_fstat.inc"
#include "wps_write_cap_kind.inc"

// Both spans end with the pipe branch: no other kind of handle gets past it here.
static u64 ReadForProcessImpl(core::Process* proc, u64 handle, void* dst, u64 len, void* user_dst, const u64* position)
{
    using core::Process;
#include "wps_read.inc"
    return u64(-1);
}
static u64 WriteForProcessImpl(core::Process* proc, u64 handle, const void* src, u64 len, const u64* position,
                               bool enforce_fs_write_cap = false, const ipc::PipeMark* start = nullptr)
{
    using core::Process;
#include "wps_write.inc"
    return u64(-1);
}
#include "wps_read_to_user.inc"
#include "wps_read_to_user_at.inc"
#include "wps_write_syscall.inc"
#include "wps_write_at.inc"
#include "wps_duplicate.inc"

} // namespace duetos::fs::routing

namespace duetos::subsystems::win32
{
#undef KDBG_3V
#define KDBG_3V(...) ((void)0)
#include "wps_do_file_write.inc"
} // namespace duetos::subsystems::win32

namespace
{

using namespace fs::routing;

constexpr auto kDeadline = std::chrono::seconds(2);
constexpr u32 kRow = 3;
constexpr u64 kFailed = u64(-1);
constexpr u64 kOddAnswer = u64(-2);

// What a DLL asks the kernel before the transfer itself, for one ReadFile or
// WriteFile on a pipe. No step may wait for the call that is parked on the pipe.
enum class Route : u32
{
    Plain,        // kernel32 without an OVERLAPPED, the CRTs
    Pe32,         // kernel32_32: what is this handle?
    Offset,       // kernel32 with an OVERLAPPED: at the offset, then what is it?
    Append,       // the same at FILE_WRITE_TO_END_OF_FILE: the size comes first
    NtByteOffset, // ntdll with a ByteOffset: a seek
};
constexpr u32 kRoutes = 5;
constexpr const char* kRouteNames[kRoutes] = {"plain", "PE32", "OVERLAPPED offset", "OVERLAPPED append", "NT offset"};

bool AskIsPipe(u64 handle)
{
    HandleStreamState state{};
    return StreamStateForProcess(&g_child, handle, nullptr, 0, &state) && state.kind == HandleStreamState::Kind::Pipe;
}

// False when a step gave another answer than the DLL gets for a pipe. `at` is
// the transfer at an offset.
bool RunPrelude(Route route, u64 handle, const std::function<u64()>& at)
{
    u64 size = 9;
    switch (route)
    {
    case Route::Plain:
        return true;
    case Route::Pe32:
        return AskIsPipe(handle);
    case Route::Append:
        if (FstatForProcess(&g_child, handle, &size) != 0 || size != 0)
            return false;
        [[fallthrough]];
    case Route::Offset:
        return at() == kFailed && AskIsPipe(handle);
    case Route::NtByteOffset:
        return SeekForProcess(&g_child, handle, 0, 0) == 0;
    }
    return false;
}

u64 ReadFileOn(Route route, u64 handle, void* dst, u64 len)
{
    if (!RunPrelude(route, handle, [&]() { return ReadToUserAtForProcess(&g_child, handle, dst, len, 0); }))
        return kOddAnswer;
    return ReadToUserForProcess(&g_child, handle, dst, len);
}

u64 WriteFileOn(Route route, u64 handle, const void* src, u64 len)
{
    if (!RunPrelude(route, handle, [&]() { return WriteAtForProcess(&g_child, handle, src, len, 0); }))
        return kOddAnswer;
    return WriteForProcessSyscall(&g_child, handle, src, len, PipeCallStart(&g_child, handle));
}

// One failed expectation for the route, with its name.
void ExpectNone(const char* what, Route route, u32 count)
{
    if (count != 0)
        std::fprintf(stderr, "%s, route %s: %u\n", what, kRouteNames[static_cast<u32>(route)], count);
    EXPECT_EQ(count, 0u);
}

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
    // False when a call was still waiting at the deadline: the caller's loop stops then.
    [[nodiscard]] bool Join()
    {
        const bool ended = WaitUntil([this]() { return done.load(std::memory_order_acquire) == threads.size(); });
        EXPECT_TRUE(ended);
        if (!ended)
            PipePoolHostCancelWaiters();
        for (std::thread& t : threads)
            t.join();
        PipePoolHostClearCancel();
        return ended;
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
        row.granted_access = fs::kWin32FileNeedRead | fs::kWin32FileNeedWrite;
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
void TestQueuedWriteEndsWithTheSession(Route route)
{
    const InheritedEnd end(/*server_writes=*/true);
    const std::vector<u8> bytes(kPipeBufBytes, 0x31);
    const u64 sizes[3] = {1, 15, kPipeBufBytes};
    u32 parked_ok = 0;
    u32 queued_ok = 0;
    u32 leaked = 0;
    bool ended = true;
    for (u32 round = 0; round < 60 && ended; ++round)
    {
        const u32 first = end.Connect();
        EXPECT_EQ(PipeWriteKernel(end.slot, bytes.data(), bytes.size()), static_cast<i64>(kPipeBufBytes));
        u64 put[2] = {0, 0};
        Workers workers;
        workers.Start([&]() { put[0] = WriteFileOn(route, end.handle, bytes.data(), sizes[round % 3]); });
        EXPECT_TRUE(WaitUntil([&]() { return PipePoolHostWaiterCount(end.slot, false) == 1; }));
        workers.Start([&]() { put[1] = WriteFileOn(route, end.handle, bytes.data(), sizes[round % 3]); });
        EXPECT_TRUE(RowHasWaiter());
        const u32 second = end.NextClient(round % 2 == 0);
        ended = workers.Join();
        parked_ok += put[0] == kFailed ? 0u : 1u;
        queued_ok += put[1] == kFailed ? 0u : 1u;
        leaked += PipeBytesReady(second) == 0 ? 0u : 1u;
        end.ReleaseClient(first);
        end.ReleaseClient(second);
        PipeDisconnect(end.slot);
    }
    ExpectNone("parked writes that did not fail", route, parked_ok);
    ExpectNone("queued writes that did not fail", route, queued_ok);
    ExpectNone("writes that reached the next client", route, leaked);
    // A call that starts now belongs to the client that is there now.
    const u32 last = end.Connect();
    EXPECT_EQ(WriteFileOn(route, end.handle, bytes.data(), 3), 3u);
    EXPECT_EQ(PipeBytesReady(last), 3u);
    end.ReleaseClient(last);
}

// The same for reads: the next client's bytes stay in the pipe.
void TestQueuedReadEndsWithTheSession(Route route)
{
    const InheritedEnd end(/*server_writes=*/false);
    const u8 text[4] = {'n', 'e', 'x', 't'};
    u32 not_ended = 0;
    u32 taken = 0;
    bool ended = true;
    for (u32 round = 0; round < 60 && ended; ++round)
    {
        const u32 first = end.Connect();
        u8 got[2][8] = {};
        u64 n[2] = {9, 9};
        Workers workers;
        workers.Start([&]() { n[0] = ReadFileOn(route, end.handle, got[0], sizeof(got[0])); });
        EXPECT_TRUE(WaitUntil([&]() { return PipePoolHostWaiterCount(end.slot, true) == 1; }));
        workers.Start([&]() { n[1] = ReadFileOn(route, end.handle, got[1], sizeof(got[1])); });
        EXPECT_TRUE(RowHasWaiter());
        const u32 second = end.NextClient(round % 2 == 0);
        EXPECT_EQ(PipeWriteKernel(second, text, sizeof(text)), 4);
        ended = workers.Join();
        not_ended += (n[0] == 0 && n[1] == 0) ? 0u : 1u;
        taken += PipeBytesReady(end.slot) == sizeof(text) ? 0u : 1u;
        end.ReleaseClient(first);
        end.ReleaseClient(second);
        PipeDisconnect(end.slot);
    }
    ExpectNone("reads that did not see the end", route, not_ended);
    ExpectNone("reads that took the next client's bytes", route, taken);
    const u32 last = end.Connect();
    EXPECT_EQ(PipeWriteKernel(last, text, sizeof(text)), 4);
    u8 got[8] = {};
    EXPECT_EQ(ReadFileOn(route, end.handle, got, sizeof(got)), 4u);
    end.ReleaseClient(last);
}

// While another call has the row, the kernel still says what the handle is.
void TestQuestionsDoNotWait()
{
    const u8 text[3] = {'a', 'b', 'c'};
    for (const bool server_writes : {true, false})
    {
        const InheritedEnd end(server_writes);
        const u32 client = end.Connect();
        EXPECT_EQ(PipeWriteKernel(server_writes ? end.slot : client, text, sizeof(text)), 3);
        for (u32 question = 0; question < 6; ++question)
        {
            HandleStreamState state{};
            u8 got[8] = {};
            u64 size = 9;
            u64 answer = 9;
            bool known = false;
            sched::MutexLock(&g_child.win32_file_operation_locks[kRow]);
            std::atomic<bool> done{false};
            std::thread asker(
                [&]()
                {
                    switch (question)
                    {
                    case 0:
                        known = StreamStateForProcess(&g_child, end.handle, nullptr, 0, &state);
                        break;
                    case 1:
                        known = StreamStateForProcess(&g_child, end.handle, got, sizeof(got), &state);
                        break;
                    case 2:
                        answer = FstatForProcess(&g_child, end.handle, &size);
                        break;
                    case 3:
                        answer = SeekForProcess(&g_child, end.handle, 7, 0);
                        break;
                    case 4:
                        answer = ReadToUserAtForProcess(&g_child, end.handle, got, sizeof(got), 0);
                        break;
                    default:
                        answer = WriteAtForProcess(&g_child, end.handle, text, sizeof(text), 0);
                        break;
                    }
                    done.store(true, std::memory_order_release);
                });
            const bool waited = !WaitUntil([&]() { return done.load(std::memory_order_acquire); });
            sched::MutexUnlock(&g_child.win32_file_operation_locks[kRow]);
            asker.join();
            if (waited)
                std::fprintf(stderr, "question %u waits for the row\n", question);
            EXPECT_FALSE(waited);
            if (question <= 1)
            {
                EXPECT_TRUE(known && state.kind == HandleStreamState::Kind::Pipe);
                EXPECT_TRUE(state.pipe_write_end == server_writes && !state.pipe_other_gone);
                EXPECT_EQ(state.pipe_available, server_writes ? 0u : 3u);
                EXPECT_EQ(state.pipe_copied, question == 1 && !server_writes ? 3u : 0u);
                EXPECT_TRUE(state.pipe_copied == 0 || std::memcmp(got, text, 3) == 0);
            }
            else
                EXPECT_EQ(answer, question <= 3 ? 0u : kFailed);
            EXPECT_TRUE(question != 2 || size == 0);
        }
        end.ReleaseClient(client);
    }
}

// The state is read without the row, so the handle can be closed, and its slot
// in the pool taken by another pipe, between two steps of the question. The
// other pipe's bytes are not for this program.
void TestStateOfAHandleThatGoesAway()
{
    PipePoolHostReset();
    const u8 secret[6] = {'s', 'e', 'c', 'r', 'e', 't'};
    const i32 idx = PipeAlloc();
    EXPECT_TRUE(idx >= 0);
    const u32 slot = static_cast<u32>(idx);
    core::Process::Win32FileHandle& row = g_child.win32_handles[kRow];
    const u64 generation = row.generation + 1;
    row = {};
    row.generation = generation;
    row.kind = core::Process::FsBackingKind::Pipe;
    row.pipe_pool_idx = slot;
    row.granted_access = fs::kWin32FileNeedRead;
    const u64 handle = core::EncodeWin32FileHandle({kRow, 0, generation});
    HandleStreamState state{};
    u8 got[8] = {};
    EXPECT_TRUE(StreamStateForProcess(&g_child, handle, got, sizeof(got), &state));
    g_spin_hook = [&]()
    {
        row.kind = core::Process::FsBackingKind::None;
        PipeReleaseRead(slot);
        PipeReleaseWrite(slot);
        EXPECT_EQ(PipeAlloc(), idx);
        EXPECT_EQ(PipeWriteKernel(slot, secret, sizeof(secret)), 6);
    };
    EXPECT_FALSE(StreamStateForProcess(&g_child, handle, got, sizeof(got), &state));
    EXPECT_TRUE(!g_spin_hook);

    // No live row: the question fails, and so does every step of a transfer.
    u64 size = 0;
    for (const auto kind : {core::Process::FsBackingKind::None, core::Process::FsBackingKind::Reserved})
    {
        row.kind = kind;
        EXPECT_FALSE(StreamStateForProcess(&g_child, handle, nullptr, 0, &state));
        EXPECT_EQ(FstatForProcess(&g_child, handle, &size), kFailed);
        EXPECT_EQ(SeekForProcess(&g_child, handle, 0, 0), kFailed);
        EXPECT_EQ(ReadToUserAtForProcess(&g_child, handle, got, 1, 0), kFailed);
        EXPECT_EQ(WriteAtForProcess(&g_child, handle, secret, 1, 0), kFailed);
    }
    EXPECT_FALSE(StreamStateForProcess(&g_child, 0, nullptr, 0, &state));

    // Other kinds: a terminal has no position either, a file keeps its cursor
    // under the row's lock.
    row.kind = core::Process::FsBackingKind::DevPts;
    EXPECT_TRUE(StreamStateForProcess(&g_child, handle, got, sizeof(got), &state));
    EXPECT_TRUE(state.kind == HandleStreamState::Kind::Terminal && state.pipe_copied == 0);
    EXPECT_EQ(SeekForProcess(&g_child, handle, 5, 0), 0u);
    EXPECT_EQ(ReadToUserAtForProcess(&g_child, handle, got, 1, 0), kFailed);
    row.kind = core::Process::FsBackingKind::Ramfs;
    EXPECT_TRUE(StreamStateForProcess(&g_child, handle, nullptr, 0, &state));
    EXPECT_TRUE(state.kind == HandleStreamState::Kind::File);
    sched::MutexLock(&g_child.win32_file_operation_locks[kRow]);
    u64 position = 0;
    Workers workers;
    workers.Start([&]() { position = SeekForProcess(&g_child, handle, 5, 0); });
    EXPECT_TRUE(RowHasWaiter());
    sched::MutexUnlock(&g_child.win32_file_operation_locks[kRow]);
    EXPECT_TRUE(workers.Join());
    EXPECT_TRUE(position == 5 && row.cursor == 5);
    row.kind = core::Process::FsBackingKind::None;
    PipeReleaseRead(slot);
    PipeReleaseWrite(slot);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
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
        const bool ended = workers.Join();
        EXPECT_EQ(result, c.expected);
        end.ReleaseClient(first);
        end.ReleaseClient(second);
        if (!ended)
            break;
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
    workers.Start([&]() { put = WriteFileOn(Route::Plain, end.handle, text, sizeof(text)); });
    EXPECT_TRUE(RowHasWaiter());
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_child.win32_file_lock);
    ++g_child.win32_handles[kRow].generation;
    sync::SpinLockRelease(g_child.win32_file_lock, flags);
    sched::MutexUnlock(&g_child.win32_file_operation_locks[kRow]);
    EXPECT_TRUE(workers.Join());
    EXPECT_EQ(put, kFailed);
    EXPECT_EQ(PipeBytesReady(client), 0u);
    end.ReleaseClient(client);
}

} // namespace

// ---- a handle duplicated into its own process (kWin32ExtFileDuplicate: DuplicateForChild(proc, h, proc)) ----------

u32 LiveRows(const core::Process& p)
{
    u32 n = 0;
    for (const core::Process::Win32FileHandle& row : p.win32_handles)
        n += IsLiveFileKind(row.kind) ? 1u : 0u;
    return n;
}

u64 PutRow(core::Process& p, u32 slot, const core::Process::Win32FileHandle& content)
{
    core::Process::Win32FileHandle& row = p.win32_handles[slot];
    const u64 generation = row.generation + 1;
    row = content;
    row.generation = generation;
    return core::EncodeWin32FileHandle({slot, 0, generation});
}

void TestDuplicateIntoTheSameProcess()
{
    using core::Process;
    Process& p = g_child; // the process whose row locks the test models
    p = Process{};
    g_fat32_holds = 0;

    // A FAT32 file: the copy is a row of its own with its own hold and cursor.
    Process::Win32FileHandle file{};
    file.kind = Process::FsBackingKind::Fat32;
    file.cursor = 77;
    file.granted_access = fs::kWin32FileNeedRead;
    file.named_pipe_registry_slot = 5;
    file.named_pipe_registry_gen = 9;
    const u64 source = PutRow(p, 2, file);
    const u64 copy = DuplicateForChild(&p, source, &p);
    EXPECT_TRUE(copy != 0 && copy != source);
    Process::Win32FileHandleIdentity where{};
    const bool decoded = core::DecodeWin32FileHandle(copy, &where);
    EXPECT_TRUE(decoded);
    if (!decoded)
        return;
    EXPECT_TRUE(where.slot != 2);
    EXPECT_EQ(LiveRows(p), 2u);
    EXPECT_EQ(g_fat32_holds, 1); // the copy's; PutRow took none for the source
    const Process::Win32FileHandle& copied = p.win32_handles[where.slot];
    EXPECT_TRUE(copied.kind == Process::FsBackingKind::Fat32);
    EXPECT_EQ(copied.cursor, 77u);
    EXPECT_EQ(copied.granted_access, fs::kWin32FileNeedRead);
    EXPECT_EQ(copied.named_pipe_registry_slot, -1); // never a second owner of a pipe name
    p.win32_handles[2].cursor = 5;
    EXPECT_EQ(copied.cursor, 77u);

    // The source is closed: the copy is still a live handle, the source is not.
    Process::Win32FileHandle gone{};
    EXPECT_TRUE(core::ProcessDetachWin32FileHandle(&p, source, &gone));
    EXPECT_EQ(g_fat32_holds, 0); // the detach gave back the hold the copy had taken for the pair
    {
        HandleOperation still(&p, copy);
        EXPECT_TRUE(still.IsValid());
        HandleOperation stale(&p, source);
        EXPECT_FALSE(stale.IsValid());
    }
    EXPECT_EQ(DuplicateForChild(&p, source, &p), 0u); // a closed handle has nothing to copy
    EXPECT_EQ(LiveRows(p), 1u);

    // The FAT32 hold registry is full: refused, and the reserved row is free again.
    g_fat32_holds_full = true;
    EXPECT_EQ(DuplicateForChild(&p, copy, &p), 0u);
    g_fat32_holds_full = false;
    EXPECT_EQ(LiveRows(p), 1u);
    for (const Process::Win32FileHandle& row : p.win32_handles)
        EXPECT_TRUE(row.kind != Process::FsBackingKind::Reserved);

    // A pipe end: the copy owns a reference of its own, so the pipe outlives the source row.
    PipePoolHostReset();
    const i32 idx = PipeAlloc(); // one reader, one writer
    EXPECT_TRUE(idx >= 0);
    if (idx < 0)
        return;
    Process::Win32FileHandle end{};
    end.kind = Process::FsBackingKind::Pipe;
    end.pipe_pool_idx = static_cast<u32>(idx);
    end.pipe_is_write_end = true;
    end.granted_access = fs::kWin32FileNeedWrite;
    end.named_pipe_registry_slot = -1;
    const u64 pipe_source = PutRow(p, 4, end);
    const u64 pipe_copy = DuplicateForChild(&p, pipe_source, &p);
    EXPECT_TRUE(pipe_copy != 0 && pipe_copy != pipe_source);
    EXPECT_TRUE(core::ProcessDetachWin32FileHandle(&p, pipe_source, &gone));
    PipeReleaseWrite(static_cast<u32>(idx)); // what closing the source does
    EXPECT_FALSE(PipeWritersGone(static_cast<u32>(idx)));
    EXPECT_TRUE(core::ProcessDetachWin32FileHandle(&p, pipe_copy, &gone));
    PipeReleaseWrite(static_cast<u32>(idx));
    EXPECT_TRUE(PipeWritersGone(static_cast<u32>(idx)));

    // The table has one free row, then none: the last copy works, the next is
    // refused and leaves no reference behind.
    p = Process{};
    g_fat32_holds = 0;
    u64 last = 0;
    for (u32 slot = 0; slot + 1 < Process::kWin32HandleCap; ++slot)
        last = PutRow(p, slot, file);
    const u64 into_last = DuplicateForChild(&p, last, &p);
    EXPECT_TRUE(into_last != 0);
    EXPECT_EQ(LiveRows(p), Process::kWin32HandleCap);
    EXPECT_EQ(g_fat32_holds, 1);
    EXPECT_EQ(DuplicateForChild(&p, last, &p), 0u);
    EXPECT_EQ(DuplicateForChild(&p, into_last, &p), 0u);
    EXPECT_EQ(g_fat32_holds, 1);
    EXPECT_EQ(LiveRows(p), Process::kWin32HandleCap);

    // Not handles: 0, a row that is only reserved, a wrong generation.
    p = Process{};
    EXPECT_EQ(DuplicateForChild(&p, 0, &p), 0u);
    Process::Win32FileHandle reserved{};
    reserved.kind = Process::FsBackingKind::Reserved;
    EXPECT_EQ(DuplicateForChild(&p, PutRow(p, 1, reserved), &p), 0u);
    const u64 old_handle = PutRow(p, 3, file);
    (void)PutRow(p, 3, file); // the row was reused
    EXPECT_EQ(DuplicateForChild(&p, old_handle, &p), 0u);
    EXPECT_EQ(LiveRows(p), 1u);
    p = Process{};
}

int main()
{
    TestDuplicateIntoTheSameProcess();
    for (u32 route = 0; route < kRoutes; ++route)
    {
        TestQueuedWriteEndsWithTheSession(static_cast<Route>(route));
        if (static_cast<Route>(route) != Route::Append) // a write only
            TestQueuedReadEndsWithTheSession(static_cast<Route>(route));
    }
    TestQuestionsDoNotWait();
    TestStateOfAHandleThatGoesAway();
    TestQueuedFlushKnowsItsBytes();
    TestSessionEndsInTheCopyIn();
    TestClosedWhileQueued();
    PipePoolHostReset();
    return duetos_host_test::finish_main("win32_pipe_sessions");
}
