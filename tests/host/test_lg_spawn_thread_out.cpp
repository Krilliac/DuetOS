// Hosted ASan + UBSan test, lane LG-win32-kernel-syscalls, triage-B S31:
// SysProcessSpawnEx claimed a foreign-thread row for the new primary thread
// and then ignored the CopyToUser result for OutThread. A bad OutThread
// pointer leaked the row (the table has eight) and left the caller holding a
// handle it was never told about. The publish step now releases the row and
// reports failure.
//
// PublishSpawnThreadOut is extracted verbatim from spawn_syscall.cpp
// (host_kernel_function) and runs against a real Process and a fake user
// copy.

#include "host_test_helper.h"

#include "proc/process.h"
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

namespace duetos::subsystems::win32
{
namespace
{
struct ProcessSpawnThreadOut
{
    u64 thread_handle;
    u64 thread_id;
};

#include "lg_publish_spawn_thread_out.inc"
} // namespace

bool PublishForTest(core::Process* p, u64 tid, u64 user, const u64* process_handle = nullptr)
{
    return PublishSpawnThreadOut(p, tid, user, process_handle);
}
} // namespace duetos::subsystems::win32

int main()
{
    using duetos::subsystems::win32::PublishForTest;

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

    return ::duetos_host_test::finish_main("lg_spawn_thread_out");
}
