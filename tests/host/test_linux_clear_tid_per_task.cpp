// Host test for clear_child_tid (set_tid_address, CLONE_CHILD_CLEARTID): the
// kernel zeroes the word and wakes one futex waiter when a thread ends, however
// it ends. Both kernel paths are extracted verbatim:
//   subsystems/linux/syscall_misc.cpp  DoSetTidAddress, LinuxOnThreadExitClearTid
//   sched/sched.cpp                    FinalizeCurrentCancellation, the one
//                                      point every ring-3 exit and kill passes
// Reproduced fault: the pointers lived in a 64-row table that only a voluntary
// exit emptied. 64 killed threads filled it, set_tid_address then stored
// nothing, and every later pthread_join in the system hung.

#include "host_test_helper.h"

#include <map>
#include <vector>

#include "mm/uaccess_bounds.h"
#include "util/types.h"

namespace duetos::arch
{
struct SerialLineGuard
{
};
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{
struct Process
{
    u64 pid;
};
} // namespace duetos::core

namespace duetos::sched
{
enum class KillReason : u8
{
    UserKill = 1,
};
struct Task
{
    u64 id;
    const char* name;
    core::Process* process;
    u64 kill_ticket;
    u32 cancellation_defer_depth;
    u32 owned_internal_mutex_count;
    bool bootstrap_pending;
    bool cancellation_finalizing;
    u64 linux_clear_child_tid;
};
Task* g_current = nullptr;
bool g_sole_task = false;
Task* CurrentTask()
{
    return g_current;
}
Task* Current()
{
    return g_current;
}
u64 CurrentTaskId()
{
    return g_current->id;
}
bool SchedProcessReadyForExec(const core::Process*)
{
    return g_sole_task;
}
} // namespace duetos::sched

namespace duetos::core
{
Process* CurrentProcess()
{
    return sched::g_current->process;
}
} // namespace duetos::core

namespace
{
using duetos::u32;
using duetos::u64;
struct Wake
{
    u64 pid, uaddr;
};
std::map<u64, u32> g_user;
std::vector<Wake> g_wakes;
std::vector<u64> g_altstack_released;
} // namespace

namespace duetos::mm
{
bool CopyToUser(void* dst, const void* src, u64 len)
{
    // The copy may sleep on a copy-on-write page. A sleep ends at the
    // cancellation boundary, which must stay shut until the copy is done.
    EXPECT_TRUE(sched::g_current->cancellation_defer_depth != 0);
    EXPECT_FALSE(sched::g_current->cancellation_finalizing);
    EXPECT_EQ(len, u64{4});
    g_user[reinterpret_cast<u64>(dst)] = *static_cast<const u32*>(src);
    return true;
}
} // namespace duetos::mm

namespace duetos::sched
{
u64 SchedLinuxClearChildTid(const Task* task);
void SchedLinuxClearChildTidStore(Task* task, u64 user_ptr);
} // namespace duetos::sched

namespace duetos::sync
{
struct SpinLock
{
};
struct IrqFlags
{
};
IrqFlags SpinLockAcquire(SpinLock&)
{
    return {};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::subsystems::linux::internal
{
constexpr u64 kMiscUserHalfMaxExclusive = ::duetos::mm::kUserCanonicalTopExclusive;
i64 LinuxFutexWakeAddress(core::Process* proc, u64 uaddr, u32, u32 = 0xFFFFFFFFu)
{
    g_wakes.push_back({proc->pid, uaddr});
    return 1;
}
void LinuxSignalReleaseThread(u64, u64 tid)
{
    g_altstack_released.push_back(tid);
}
// The table the fix deletes; the extracted functions name it before the fix.
constexpr u64 kClearTidCap = 64;
struct ClearTidSlot
{
    bool in_use;
    u64 tid;
    u64 pid;
    u64 user_tid_ptr;
};
ClearTidSlot g_clear_tid_slots[kClearTidCap]{};
sync::SpinLock g_clear_tid_lock;
#include "lct_register.inc"
#include "lct_on_thread_exit.inc"
#include "lct_set_tid_address.inc"
} // namespace duetos::subsystems::linux::internal

namespace duetos::sched
{
u64 SchedLinuxClearChildTid(const Task* task)
{
    return task->linux_clear_child_tid;
}
void SchedLinuxClearChildTidStore(Task* task, u64 user_ptr)
{
    task->linux_clear_child_tid = user_ptr;
}
bool KillPending(const Task* task)
{
    return task->kill_ticket != 0;
}
KillReason PendingKillReason(const Task*)
{
    return KillReason::UserKill;
}
const char* KillReasonName(KillReason)
{
    return "UserKill";
}
enum class TaskTerminalContext : u8
{
    CooperativeCancellation,
};
struct TaskEnded
{
};
[[noreturn]] void SchedExitTerminal(TaskTerminalContext)
{
    EXPECT_EQ(g_current->cancellation_defer_depth, u32{0});
    throw TaskEnded{};
}
#define KASSERT(cond, subsys, msg) EXPECT_TRUE(cond)
#define KASSERT_WITH_VALUE(cond, subsys, msg, value) EXPECT_TRUE(cond)
using arch::SerialWrite;
using arch::SerialWriteHex;
#include "lct_finalize.inc"
#undef KASSERT
#undef KASSERT_WITH_VALUE
} // namespace duetos::sched

namespace
{
using namespace duetos;
namespace li = subsystems::linux::internal;

core::Process g_proc{77};
u64 g_next_tid = 100;

void Start(sched::Task& task, u64 clear_tid_ptr)
{
    task = {};
    task.id = g_next_tid++;
    task.name = "t";
    task.process = &g_proc;
    sched::g_current = &task;
    EXPECT_EQ(li::DoSetTidAddress(clear_tid_ptr), static_cast<i64>(task.id));
}

// A signal kill, a sibling's exit_group and exit(2) itself all end here.
void End(sched::Task& task)
{
    sched::g_current = &task;
    task.kill_ticket = 1;
    bool ended = false;
    try
    {
        sched::FinalizeCurrentCancellation(&task);
    }
    catch (const sched::TaskEnded&)
    {
        ended = true;
    }
    EXPECT_TRUE(ended);
}
} // namespace

int main()
{
    sched::Task task{};
    u32 cleared = 0;
    // 64 threads killed, never exiting by themselves.
    for (u64 i = 0; i < 64; ++i)
    {
        g_user[0x10000 + i * 4] = 9;
        Start(task, 0x10000 + i * 4);
        End(task);
        cleared += g_user[0x10000 + i * 4] == 0 ? 1 : 0;
    }
    EXPECT_EQ(cleared, u32{64});
    EXPECT_EQ(g_wakes.size(), size_t{64});
    EXPECT_EQ(g_altstack_released.size(), size_t{64});

    // The next thread is still joined: the word is zero, one waiter woken once.
    g_wakes.clear();
    g_user[0x20000] = 9;
    Start(task, 0x20000);
    End(task);
    EXPECT_EQ(g_user[0x20000], u32{0});
    EXPECT_EQ(g_wakes.size(), size_t{1});
    if (!g_wakes.empty())
    {
        EXPECT_EQ(g_wakes[0].pid, u64{77});
        EXPECT_EQ(g_wakes[0].uaddr, u64{0x20000});
    }

    // set_tid_address(NULL) withdraws it; a misaligned or kernel address and a
    // thread nobody can join (the last one of the process) write nothing.
    g_wakes.clear();
    Start(task, 0x20000);
    EXPECT_EQ(li::DoSetTidAddress(0), static_cast<i64>(task.id));
    End(task);
    Start(task, 0x20002);
    End(task);
    Start(task, 0xFFFFFFFF80000000ULL);
    End(task);
    g_user[0x30000] = 9;
    sched::g_sole_task = true;
    Start(task, 0x30000);
    End(task);
    EXPECT_EQ(g_user[0x30000], u32{9});
    EXPECT_EQ(g_wakes.size(), size_t{0});

    return ::duetos_host_test::finish_main("linux_clear_tid_per_task");
}
