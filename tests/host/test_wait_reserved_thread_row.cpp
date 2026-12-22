// test_wait_reserved_thread_row.cpp - SYS_WAIT_MULTI on foreign-thread rows.
//
// A suspended spawn marks its parent's row in_use with tid 0 before the child
// exists. Tid 0 belongs to no thread, so a wait that only looked at in_use
// reported the row as a thread that had already exited.
//
// Links the shipping wait_syscall.cpp; everything below it is a stub.

#include "host_test_helper.h"

#include "arch/x86_64/traps.h"
#include "ipc/handle_table.h"
#include "ipc/kwait_multi.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "subsystems/win32/apc_syscall.h"
#include "subsystems/win32/custom.h"
#include "subsystems/win32/wait_syscall.h"
#include "sync/spinlock.h"

namespace
{
using duetos::u32;
using duetos::u64;
namespace core = duetos::core;
namespace ipc = duetos::ipc;

core::Process g_proc{};
constexpr u64 kLiveTid = 77;
int g_waits = 0;
} // namespace

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::sched
{
core::Process* SchedFindProcessByTidRetained(u64 tid)
{
    return tid == kLiveTid ? &g_proc : nullptr;
}
bool SchedThreadExistsByTid(u64 tid)
{
    return tid == kLiveTid;
}
bool SchedTaskTestAndClearAlert()
{
    return false;
}
} // namespace duetos::sched

namespace duetos::ipc
{
KObject* HandleTableLookupRef(HandleTable&, Handle, KObjectType, u64)
{
    return nullptr;
}
void KObjectRelease(KObject*) {}
KMultiWaitResult KMultiWait(const KMultiWaitRequest& request)
{
    ++g_waits;
    const bool ready = request.items[0].ready(request.items[0].context, request.items[0].key);
    return {ready ? KMultiWaitStatus::Signaled : KMultiWaitStatus::TimedOut, 0};
}
} // namespace duetos::ipc

namespace duetos::core
{
Process* CurrentProcess()
{
    return &g_proc;
}
void ProcessRelease(Process*) {}
ProcessLifecycleState ProcessLifecycleLoad(const Process*)
{
    return ProcessLifecycleState::Exited;
}
Process* ProcessLookupWin32ProcessHandleRetained(Process*, u64, bool*)
{
    return nullptr;
}
bool ProcessStdinHasInput(Process*)
{
    return false;
}
void ProcessClaimStdinFocus(Process*) {}
bool IsWin32FileHandle(u64)
{
    return false;
}
UserAbiWordStatus ProcessCopyUserAbiWordFrom(const Process*, const void* user_src, u64* value_out)
{
    *value_out = *static_cast<const u64*>(user_src);
    return UserAbiWordStatus::Ok;
}
} // namespace duetos::core

namespace duetos::subsystems::win32
{
bool HasPendingUserApcForCurrentTask()
{
    return false;
}
namespace custom
{
void OnMutexAcquire(core::Process*, u32) {}
} // namespace custom
} // namespace duetos::subsystems::win32

namespace
{
u64 WaitOn(u64 handle)
{
    duetos::arch::TrapFrame frame{};
    frame.rdi = 1;
    frame.rsi = reinterpret_cast<u64>(&handle);
    duetos::subsystems::win32::DoWaitMulti(&frame);
    return frame.rax;
}
} // namespace

int main()
{
    constexpr u64 kFailed = ~u64{0};
    constexpr u64 kRow = 3;
    constexpr u64 kHandle = core::Process::kWin32ForeignThreadBase + kRow;
    auto& row = g_proc.win32_foreign_threads[kRow];

    // Free row.
    EXPECT_EQ(WaitOn(kHandle), kFailed);

    // Reserved by a spawn that has not published its thread yet.
    row.in_use = true;
    row.spawned_child = true;
    row.tid = 0;
    EXPECT_EQ(WaitOn(kHandle), kFailed);
    EXPECT_EQ(g_waits, 0);

    // Published and running: the wait times out.
    row.tid = kLiveTid;
    EXPECT_EQ(WaitOn(kHandle), 0x102u);

    // A real thread that is gone is signaled.
    row.tid = kLiveTid + 1;
    EXPECT_EQ(WaitOn(kHandle), 0u);
    EXPECT_EQ(g_waits, 2);

    return ::duetos_host_test::finish_main("wait_reserved_thread_row");
}
