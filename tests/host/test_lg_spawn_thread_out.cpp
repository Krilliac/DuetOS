// Hosted ASan + UBSan test, lane LG-win32-kernel-syscalls, triage-B S31:
// SysProcessSpawnEx claimed a foreign-thread row for the new primary thread
// and then ignored the CopyToUser result for OutThread. A bad OutThread
// pointer leaked the row (the table has eight) and left the caller holding a
// handle it was never told about. The publish step now releases the row and
// reports failure.
//
// PublishSpawnThreadOut and PrepareChildStdio are extracted verbatim from
// spawn_syscall.cpp (host_kernel_function) and run against a real Process
// and a fake user copy. A suspended child can only be started through
// hThread, so its row is reserved before the child is published.

#include "host_test_helper.h"

#include "fs/file_route.h"
#include "mm/address_space.h"
#include "proc/process.h"
#include "proc/spawn.h"
#include "subsystems/win32/proc_env.h"
#include "sync/spinlock.h"

#include <cstring>

namespace
{
using duetos::u64;
namespace core = duetos::core;

core::Process g_proc{};
constexpr u64 kGoodUser = 0x4000;
bool g_copy_ok = true;
u64 g_copied[3] = {0, 0, 0};

u64 UsedRows()
{
    u64 n = 0;
    for (u64 i = 0; i < core::Process::kWin32ForeignThreadCap; ++i)
        n += g_proc.win32_foreign_threads[i].in_use ? 1 : 0;
    return n;
}

void Reset()
{
    std::memset(g_proc.win32_foreign_threads, 0, sizeof(g_proc.win32_foreign_threads));
    g_copy_ok = true;
    g_copied[0] = g_copied[1] = g_copied[2] = 0;
}
} // namespace

namespace duetos::mm
{
bool CopyToUser(void* user_dst, const void* kernel_src, u64 len)
{
    // {thread_handle, thread_id} alone, or with the process handle appended.
    if (!g_copy_ok || reinterpret_cast<u64>(user_dst) != kGoodUser || (len != 16 && len != 24))
        return false;
    std::memcpy(g_copied, kernel_src, len);
    return true;
}
} // namespace duetos::mm

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace
{
int g_installs = 0;
}

namespace duetos::core
{
void ProcessRetain(Process*) {}
void ProcessRelease(Process*) {}
u64 ProcessInstallWin32ProcessHandle(Process*, Process*, bool)
{
    ++g_installs;
    return 0x1700;
}
bool SpawnAttachPipeStdio(Process*, const SpawnStdioPipeConfig&)
{
    return true;
}
} // namespace duetos::core

namespace duetos::fs::routing
{
u64 CloseForProcess(core::Process*, u64)
{
    return 0;
}
} // namespace duetos::fs::routing

namespace duetos::mm
{
bool AddressSpaceWriteUserMemory(AddressSpace*, u64, const void*, u64)
{
    return true;
}
} // namespace duetos::mm

namespace duetos::subsystems::win32
{
namespace
{
struct ProcessSpawnThreadOut
{
    u64 thread_handle;
    u64 thread_id;
};

struct BorrowedParentStdio
{
    core::SpawnStdioPipeConfig pipe_cfg{};
    u64 file_handles[3]{};
    bool has_pipe_stream = false;
    bool has_file_stream = false;
};

struct SpawnStdioPrepareContext
{
    core::Process* parent = nullptr;
    const BorrowedParentStdio* stdio = nullptr;
    bool have_bundle = false;
    bool start_suspended = false;
    bool want_process_handle = false;
    bool want_thread_row = false;
    const char* cwd = nullptr;
    u64 process_handle = 0;
    u64 thread_row = core::Process::kWin32ForeignThreadCap;
};

u64 InheritOneStdHandle(core::Process*, core::Process*, u64)
{
    return 0;
}

#include "lg_reserve_spawn_thread_row.inc"
#include "lg_release_spawn_thread_row.inc"
#include "lg_prepare_child_stdio.inc"
#include "lg_publish_spawn_thread_out.inc"
} // namespace

SpawnStdioPrepareContext g_context;

bool PrepareForTest(core::Process* parent, core::Process* child, bool suspended)
{
    g_context = SpawnStdioPrepareContext{};
    g_context.parent = parent;
    g_context.start_suspended = suspended;
    g_context.want_process_handle = true;
    g_context.want_thread_row = suspended;
    return PrepareChildStdio(child, &g_context);
}

u64 PreparedThreadRow()
{
    return g_context.thread_row;
}

bool PublishForTest(core::Process* p, u64 tid, u64 user, const u64* process_handle = nullptr,
                    u64 reserved_row = core::Process::kWin32ForeignThreadCap)
{
    return PublishSpawnThreadOut(p, tid, user, process_handle, reserved_row);
}

// The same call with the reservation in the caller's variable, as
// SysProcessSpawnEx holds it: its cleanup releases whatever is left there.
bool PublishOwnedForTest(core::Process* p, u64 tid, u64 user, u64& row)
{
    return PublishSpawnThreadOut(p, tid, user, nullptr, row);
}

u64 ReserveForTest(core::Process* p)
{
    return ReserveSpawnThreadRow(p);
}

void ReleaseForTest(core::Process* p, u64 row)
{
    ReleaseSpawnThreadRow(p, row, 0);
}
} // namespace duetos::subsystems::win32

int main()
{
    using duetos::subsystems::win32::PreparedThreadRow;
    using duetos::subsystems::win32::PrepareForTest;
    using duetos::subsystems::win32::PublishForTest;
    using duetos::subsystems::win32::PublishOwnedForTest;
    using duetos::subsystems::win32::ReleaseForTest;
    using duetos::subsystems::win32::ReserveForTest;
    static core::Process child{};

    // Success: a row is claimed and {handle, tid} reaches the caller.
    Reset();
    EXPECT_TRUE(PublishForTest(&g_proc, 77, kGoodUser));
    EXPECT_EQ(UsedRows(), 1u);
    EXPECT_EQ(g_copied[0], core::Process::kWin32ForeignThreadBase);
    EXPECT_EQ(g_copied[1], 77u);
    EXPECT_EQ(g_proc.win32_foreign_threads[0].tid, 77u);

    // Unmapped OutThread: failure, and the row count is unchanged.
    Reset();
    EXPECT_TRUE(!PublishForTest(&g_proc, 78, kGoodUser + 8));
    EXPECT_EQ(UsedRows(), 0u);
    EXPECT_EQ(g_proc.win32_foreign_threads[0].tid, 0u);

    // Repeated bad pointers never exhaust the eight-row table.
    Reset();
    for (u64 i = 0; i < 32; ++i)
        EXPECT_TRUE(!PublishForTest(&g_proc, 100 + i, 0));
    EXPECT_EQ(UsedRows(), 0u);
    EXPECT_TRUE(PublishForTest(&g_proc, 200, kGoodUser));
    EXPECT_EQ(UsedRows(), 1u);

    // A failed copy releases only its own row, not an earlier live one.
    Reset();
    EXPECT_TRUE(PublishForTest(&g_proc, 1, kGoodUser));
    EXPECT_TRUE(!PublishForTest(&g_proc, 2, 0));
    EXPECT_EQ(UsedRows(), 1u);
    EXPECT_EQ(g_proc.win32_foreign_threads[0].tid, 1u);
    EXPECT_TRUE(!g_proc.win32_foreign_threads[1].in_use);

    // Table full: handle 0 is reported but the call still succeeds.
    Reset();
    for (u64 i = 0; i < core::Process::kWin32ForeignThreadCap; ++i)
        EXPECT_TRUE(PublishForTest(&g_proc, 300 + i, kGoodUser));
    EXPECT_EQ(UsedRows(), core::Process::kWin32ForeignThreadCap);
    EXPECT_TRUE(PublishForTest(&g_proc, 999, kGoodUser));
    EXPECT_EQ(g_copied[0], 0u);
    EXPECT_EQ(g_copied[1], 999u);
    EXPECT_EQ(UsedRows(), core::Process::kWin32ForeignThreadCap);

    // OutThread | OutProcess: one copy-out carries both handles, and the
    // thread row is marked as a spawned child so the creator may resume it.
    Reset();
    const u64 proc_handle = 0x1700;
    EXPECT_TRUE(PublishForTest(&g_proc, 500, kGoodUser, &proc_handle));
    EXPECT_EQ(g_copied[0], core::Process::kWin32ForeignThreadBase);
    EXPECT_EQ(g_copied[1], 500u);
    EXPECT_EQ(g_copied[2], 0x1700u);
    EXPECT_TRUE(g_proc.win32_foreign_threads[0].spawned_child);

    // Failed copy-out of the pair: the thread row is released (the caller
    // closes the process handle on the false return).
    Reset();
    EXPECT_TRUE(!PublishForTest(&g_proc, 501, 0, &proc_handle));
    EXPECT_EQ(UsedRows(), 0u);
    EXPECT_TRUE(!g_proc.win32_foreign_threads[0].spawned_child);

    // Suspended spawn with every row taken: the prepare step refuses, so the
    // child is never published (it could never be resumed).
    Reset();
    for (u64 i = 0; i < core::Process::kWin32ForeignThreadCap; ++i)
        EXPECT_TRUE(PublishForTest(&g_proc, 600 + i, kGoodUser));
    g_installs = 0;
    EXPECT_TRUE(!PrepareForTest(&g_proc, &child, true));
    EXPECT_EQ(g_installs, 0);
    // A running child needs no thread row to make progress.
    EXPECT_TRUE(PrepareForTest(&g_proc, &child, false));

    // Suspended spawn with room: the row is held before publication.
    Reset();
    EXPECT_TRUE(PrepareForTest(&g_proc, &child, true));
    EXPECT_EQ(PreparedThreadRow(), 0u);
    EXPECT_EQ(UsedRows(), 1u);
    EXPECT_TRUE(g_proc.win32_foreign_threads[0].spawned_child);
    EXPECT_EQ(g_proc.win32_foreign_threads[0].tid, 0u);

    // Publishing fills the reserved row instead of claiming a second one.
    EXPECT_TRUE(PublishForTest(&g_proc, 700, kGoodUser, &proc_handle, PreparedThreadRow()));
    EXPECT_EQ(UsedRows(), 1u);
    EXPECT_EQ(g_copied[0], core::Process::kWin32ForeignThreadBase);
    EXPECT_EQ(g_proc.win32_foreign_threads[0].tid, 700u);

    // A faulting copy-out releases the reserved row too.
    Reset();
    EXPECT_TRUE(PrepareForTest(&g_proc, &child, true));
    EXPECT_TRUE(!PublishForTest(&g_proc, 701, 0, &proc_handle, PreparedThreadRow()));
    EXPECT_EQ(UsedRows(), 0u);

    // Publish takes the reservation over. A sibling that reserves the row it
    // freed keeps it through the failed spawn's cleanup.
    Reset();
    EXPECT_TRUE(PrepareForTest(&g_proc, &child, true));
    u64 row = PreparedThreadRow();
    EXPECT_TRUE(!PublishOwnedForTest(&g_proc, 702, 0, row));
    EXPECT_EQ(ReserveForTest(&g_proc), 0u);
    ReleaseForTest(&g_proc, row);
    EXPECT_EQ(UsedRows(), 1u);

    // With no thread id there is nothing to fill the row with; it is not kept.
    Reset();
    EXPECT_TRUE(PrepareForTest(&g_proc, &child, true));
    row = PreparedThreadRow();
    EXPECT_TRUE(!PublishOwnedForTest(&g_proc, 0, 0, row));
    EXPECT_EQ(UsedRows(), 0u);

    return ::duetos_host_test::finish_main("lg_spawn_thread_out");
}
