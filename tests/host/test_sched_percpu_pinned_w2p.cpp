// w2p: every "current CPU" read-modify-write in the scheduler, the address
// space layer and the ring-3 entry preamble must survive a preemption plus a
// cross-CPU migration at each interrupt window it exposes.
//
// The shape (same as f1754438's CurrentTask fix): cpu::CurrentCpu() resolves
// the per-CPU block (RDMSR GSBASE) and a LATER instruction loads or stores a
// field of it. With IF=1 a timer IRQ between the two can preempt the task and
// a peer CPU can steal it; the access then hits the CPU the task LEFT, which
// now runs another task. The fixes route every such access through one
// primitive, cpu::CurrentCpuPinned (IRQs masked across resolve + access).
//
// The fixture compiles the production functions from kernel/sched/sched.cpp
// and kernel/mm/address_space.cpp against a deterministic two-CPU model. An
// armed "IRQ" fires at the Nth interrupt window seen with IF=1: the running
// task migrates to the peer CPU (whose switch-in republishes the task's
// AddressSpace, TSS.RSP0 and kernel_rsp, as the real context switch does) and
// the source CPU switches to another task. Per-CPU fields that production
// code writes are small wrapper types that count any write landing on a CPU
// that is NOT running the task performing it.
//
// Build W2P_RED_BASELINE against HEAD-before-w2p sources to see the failures
// (the HEAD ring-3 entry preamble is reproduced below for that build only).
#include "host_test_helper.h"

#include "util/types.h"

#include <cstdio>

namespace duetos
{
namespace core
{
struct Process
{
    u32 pid;
};
} // namespace core

namespace mm
{
struct AddressSpace
{
    u32 tag;
};
} // namespace mm

namespace sim
{
int g_foreign_writes = 0; // per-CPU writes that hit a CPU not running the writer
bool IsRunningCpuSlot(const void* field_owner_cpu);
} // namespace sim

// Per-CPU field wrappers: a write is "foreign" when it lands on a CPU other
// than the one executing the writer at that instant.
template <typename T> struct SimSlot
{
    T value;
    SimSlot& operator=(T v)
    {
        if (!sim::IsRunningCpuSlot(this))
        {
            ++sim::g_foreign_writes;
        }
        value = v;
        return *this;
    }
    SimSlot& operator++()
    {
        if (!sim::IsRunningCpuSlot(this))
        {
            ++sim::g_foreign_writes;
        }
        ++value;
        return *this;
    }
    operator T() const { return value; }
};

namespace sched
{
struct Task
{
    u64 id;
    u8* stack_base;
    u64 stack_size;
    core::Process* process;
    mm::AddressSpace* as;
    u32 cancellation_defer_depth;
    bool bootstrap_pending;
    bool cancellation_finalizing;
    bool kill_pending;
    u32 owned_internal_mutex_count;
    u32 syscall_service_depth;
    u32 user_work_pending;
};

class ScopedSyscallServiceAccounting
{
  public:
    ScopedSyscallServiceAccounting();
    ~ScopedSyscallServiceAccounting();

    ScopedSyscallServiceAccounting(const ScopedSyscallServiceAccounting&) = delete;
    ScopedSyscallServiceAccounting& operator=(const ScopedSyscallServiceAccounting&) = delete;

  private:
    Task* task_;
};
} // namespace sched

namespace cpu
{
struct PerCpu
{
    u32 cpu_id;
    sched::Task* current_task;
    mm::AddressSpace* current_as;
    SimSlot<bool> need_resched;
    SimSlot<u64> kernel_rsp;
    SimSlot<u64> tss_rsp0;
    SimSlot<u64> sched_tasks_live;
};
} // namespace cpu

namespace sim
{
constexpr u64 kRflagsIf = 1ULL << 9;

bool g_if = true;
u32 g_running_cpu = 0;
cpu::PerCpu g_cpus[2] = {};
sched::Task* g_actual = nullptr; // ground truth: the task whose code is executing
sched::Task* g_switch_in = nullptr;
int g_fire_at = -1; // Nth IF=1 window (0-based) fires; negative = disarmed
int g_windows = 0;
int g_migrations = 0;

u64 StackTop(const sched::Task* t)
{
    return (t == nullptr || t->stack_base == nullptr) ? 0 : reinterpret_cast<u64>(t->stack_base) + t->stack_size;
}

// The real switch-in publishes the incoming task's AS, TSS.RSP0 and
// kernel_rsp on the CPU that runs it. Raw stores: this is the scheduler.
void SwitchIn(u32 cpu, sched::Task* t)
{
    g_cpus[cpu].current_task = t;
    g_cpus[cpu].current_as = (t != nullptr) ? t->as : nullptr;
    g_cpus[cpu].tss_rsp0.value = StackTop(t);
    g_cpus[cpu].kernel_rsp.value = StackTop(t);
}

void Reset(sched::Task* running, sched::Task* peer_task, sched::Task* switch_in)
{
    g_if = true;
    g_running_cpu = 0;
    for (u32 i = 0; i < 2; ++i)
    {
        g_cpus[i] = cpu::PerCpu{};
        g_cpus[i].cpu_id = i;
    }
    SwitchIn(0, running);
    SwitchIn(1, peer_task);
    g_actual = running;
    g_switch_in = switch_in;
    g_fire_at = -1;
    g_windows = 0;
    g_migrations = 0;
    g_foreign_writes = 0;
}

bool IsRunningCpuSlot(const void* field)
{
    const auto* f = static_cast<const u8*>(field);
    const auto* lo = reinterpret_cast<const u8*>(&g_cpus[g_running_cpu]);
    return f >= lo && f < lo + sizeof(cpu::PerCpu);
}

// One instruction boundary at which a pending interrupt may be taken.
void IrqWindow()
{
    if (!g_if)
    {
        return;
    }
    const int index = g_windows++;
    if (index != g_fire_at)
    {
        return;
    }
    const u32 dst = 1u - g_running_cpu;
    SwitchIn(g_running_cpu, g_switch_in);
    SwitchIn(dst, g_actual);
    g_running_cpu = dst;
    ++g_migrations;
}
} // namespace sim

namespace cpu
{
bool BspInstalled()
{
    sim::IrqWindow();
    return true;
}
PerCpu* CurrentCpu()
{
    // The RDMSR has resolved this CPU's block; the caller's field access is
    // a later instruction, so an IRQ may land between.
    PerCpu* p = &sim::g_cpus[sim::g_running_cpu];
    sim::IrqWindow();
    return p;
}
} // namespace cpu

namespace arch
{
u64 ReadRflags()
{
    return sim::g_if ? (sim::kRflagsIf | 2u) : 2u;
}
void Cli()
{
    sim::g_if = false;
}
void Sti()
{
    sim::g_if = true;
    sim::IrqWindow();
}
void TssSetRsp0(u64 rsp0)
{
    cpu::CurrentCpu()->tss_rsp0 = rsp0;
}
} // namespace arch

namespace cpu
{
// Model of kernel/cpu/percpu.h's guard: save IF, cli, resolve; sti on exit
// only if IF was set.
class CurrentCpuPinned
{
  public:
    CurrentCpuPinned() : m_restore_if((arch::ReadRflags() & sim::kRflagsIf) != 0)
    {
        arch::Cli();
        m_cpu = CurrentCpu();
    }
    ~CurrentCpuPinned()
    {
        if (m_restore_if)
        {
            arch::Sti();
        }
    }
    CurrentCpuPinned(const CurrentCpuPinned&) = delete;
    CurrentCpuPinned& operator=(const CurrentCpuPinned&) = delete;
    PerCpu* Get() const { return m_cpu; }
    PerCpu* operator->() const { return m_cpu; }

  private:
    bool m_restore_if;
    PerCpu* m_cpu = nullptr;
};
} // namespace cpu
} // namespace duetos

#define KASSERT(cond, subsys, msg)                                                                                     \
    do                                                                                                                 \
    {                                                                                                                  \
        (void)(subsys);                                                                                                \
        (void)(msg);                                                                                                   \
        EXPECT_TRUE(cond);                                                                                             \
    } while (0)
#define DUETOS_NO_SANITIZE_WRAP

namespace duetos::sched
{
sched::Task* g_finalized = nullptr;
int g_finalize_calls = 0;

bool KillPending(const Task* t)
{
    sim::IrqWindow();
    return t->kill_pending;
}
void FinalizeCurrentCancellation(Task* task)
{
    ++g_finalize_calls;
    g_finalized = task;
}

#include "w2p_current.inc"
#if defined(W2P_RED_BASELINE)
// HEAD's accessor (its `bool&` cannot bind the counting wrapper).
inline SimSlot<bool>& NeedResched()
{
    return cpu::CurrentCpu()->need_resched;
}
#endif
#include "w2p_maybe_finalize.inc"
#include "w2p_defer_enter.inc"
#include "w2p_defer_leave.inc"
#include "w2p_take_user_work.inc"
#include "w2p_kstack_top.inc"
#if defined(W2P_RED_BASELINE)
// HEAD's ring-3 entry preamble (proc/spawn.cpp, syscall_clone.cpp,
// thread_syscall.cpp before w2p), reproduced verbatim for the RED build.
u64 SchedPublishCurrentKernelStackTop()
{
    const u64 kstack_top = sched::SchedCurrentKernelStackTop();
    if (kstack_top == 0)
    {
        return 0;
    }
    arch::TssSetRsp0(kstack_top);
    cpu::CurrentCpu()->kernel_rsp = kstack_top;
    return kstack_top;
}
#else
#include "w2p_publish_kstack.inc"
#endif
#include "w2p_syscall_acct_ctor.inc"
#include "w2p_syscall_acct_dtor.inc"
#include "w2p_set_need_resched.inc"
#include "w2p_take_need_resched.inc"
#include "w2p_inc_live.inc"
} // namespace duetos::sched

namespace duetos::mm
{
#include "w2p_as_current.inc"
} // namespace duetos::mm

namespace
{
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::mm::AddressSpace;
using duetos::sched::Task;
namespace sim = duetos::sim;
namespace sched = duetos::sched;

duetos::core::Process g_proc_self{100};
duetos::core::Process g_proc_other{200};
AddressSpace g_as_self{1};
AddressSpace g_as_other{2};
alignas(16) u8 g_stack_self[64];
alignas(16) u8 g_stack_other[64];
alignas(16) u8 g_stack_idle[64];

Task g_self{};
Task g_other{};
Task g_peer_idle{};

void ResetTasks()
{
    g_self = Task{7, g_stack_self, sizeof(g_stack_self), &g_proc_self, &g_as_self, 0, false, false, false, 0, 0, 0};
    g_other =
        Task{11, g_stack_other, sizeof(g_stack_other), &g_proc_other, &g_as_other, 0, false, false, false, 0, 0, 0};
    g_peer_idle = Task{1, g_stack_idle, sizeof(g_stack_idle), nullptr, nullptr, 0, false, false, false, 0, 0, 0};
    sched::g_finalized = nullptr;
    sched::g_finalize_calls = 0;
}

// Run `op` once per interrupt window it exposes (plus once from an IF=0
// caller), checking `verify` after each run. Returns the number of windows
// that actually migrated the task; at least one is required, otherwise the
// loop proved nothing.
template <typename Op, typename Verify> int EveryWindow(const char* name, Op op, Verify verify)
{
    int fired = 0;
    for (int fire = 0; fire < 64; ++fire)
    {
        ResetTasks();
        sim::Reset(&g_self, &g_peer_idle, &g_other);
        sim::g_fire_at = fire;
        op();
        const bool migrated = sim::g_migrations != 0;
        const bool held = verify();
        if (!held || sim::g_foreign_writes != 0)
        {
            std::fprintf(stderr, "%s: window %d: invariant %s, %d foreign per-CPU write(s)\n", name, fire,
                         held ? "held" : "BROKEN", sim::g_foreign_writes);
        }
        EXPECT_TRUE(held);
        EXPECT_EQ(sim::g_foreign_writes, 0);
        EXPECT_TRUE(sim::g_if); // IF=1 caller gets IRQs back
        if (!migrated)
        {
            break;
        }
        ++fired;
    }

    // IF=0 caller: no window may open and IF must stay clear.
    ResetTasks();
    sim::Reset(&g_self, &g_peer_idle, &g_other);
    sim::g_if = false;
    sim::g_fire_at = 0;
    op();
    EXPECT_TRUE(verify());
    EXPECT_FALSE(sim::g_if);
    EXPECT_EQ(sim::g_migrations, 0);
    EXPECT_EQ(sim::g_foreign_writes, 0);

    std::printf("%s: %d migration window(s) exercised\n", name, fired);
    EXPECT_TRUE(fired >= 1);
    return fired;
}

// Item 1: AddressSpaceCurrent returned the AS of the task running on the
// CPU this task had just left.
void CheckAddressSpaceCurrent()
{
    AddressSpace* seen = nullptr;
    EveryWindow(
        "AddressSpaceCurrent", [&] { seen = duetos::mm::AddressSpaceCurrent(); }, [&] { return seen == &g_as_self; });
}

// Items 2/3: the cancellation finalizer and the deferral depth act on the
// CURRENT task only. g_other (which takes this task's old CPU) has a kill
// pending with no deferral: a stale identity finalized it.
void CheckCancellation()
{
    EveryWindow(
        "MaybeFinalizeCurrentCancellation",
        [&]
        {
            g_other.kill_pending = true;
            sched::MaybeFinalizeCurrentCancellation();
        },
        [&] { return sched::g_finalize_calls == 0 && sched::g_finalized == nullptr; });

    EveryWindow(
        "MaybeFinalizeCurrentCancellation(self pending)",
        [&]
        {
            g_self.kill_pending = true;
            sched::MaybeFinalizeCurrentCancellation();
        },
        [&] { return sched::g_finalize_calls == 1 && sched::g_finalized == &g_self; });

    EveryWindow(
        "CancellationDeferEnterCurrent", [&] { EXPECT_TRUE(sched::CancellationDeferEnterCurrent()); },
        [&] { return g_self.cancellation_defer_depth == 1 && g_other.cancellation_defer_depth == 0; });

    EveryWindow(
        "CancellationDeferLeaveCurrent",
        [&]
        {
            g_self.cancellation_defer_depth = 1;
            g_other.cancellation_defer_depth = 1;
            sched::CancellationDeferLeaveCurrent();
        },
        [&]
        {
            return g_self.cancellation_defer_depth == 0 && g_other.cancellation_defer_depth == 1 &&
                   sched::g_finalize_calls == 0;
        });
}

// Item 4: the syscall-service depth must rise and fall on the same task.
void CheckSyscallAccounting()
{
    bool inside_ok = false;
    EveryWindow(
        "ScopedSyscallServiceAccounting",
        [&]
        {
            sched::ScopedSyscallServiceAccounting scope;
            inside_ok = g_self.syscall_service_depth == 1 && g_other.syscall_service_depth == 0;
        },
        [&] { return inside_ok && g_self.syscall_service_depth == 0 && g_other.syscall_service_depth == 0; });
}

// Item 5: pending user work is taken from the current task only.
void CheckTakeUserWork()
{
    u32 taken = 0xFFFFu;
    EveryWindow(
        "SchedCurrentTaskTakeUserWork",
        [&]
        {
            g_self.user_work_pending = 3;
            g_other.user_work_pending = 5;
            taken = sched::SchedCurrentTaskTakeUserWork();
        },
        [&] { return taken == 3 && g_self.user_work_pending == 0 && g_other.user_work_pending == 5; });
}

// Item 6: the ring-3 entry preamble. Afterwards every CPU's TSS.RSP0 and
// kernel_rsp must be the kernel-stack top of the task it runs; the counting
// wrappers additionally reject a store into a CPU not running this task.
void CheckKernelStackPublish()
{
    u64 top = 0;
    EveryWindow(
        "SchedCurrentKernelStackTop", [&] { top = sched::SchedCurrentKernelStackTop(); },
        [&] { return top == sim::StackTop(&g_self); });

    EveryWindow(
        "SchedPublishCurrentKernelStackTop", [&] { top = sched::SchedPublishCurrentKernelStackTop(); },
        [&]
        {
            bool ok = top == sim::StackTop(&g_self);
            for (u32 cpu = 0; cpu < 2; ++cpu)
            {
                const u64 want = sim::StackTop(sim::g_cpus[cpu].current_task);
                ok = ok && sim::g_cpus[cpu].tss_rsp0.value == want && sim::g_cpus[cpu].kernel_rsp.value == want;
            }
            return ok;
        });
}

// Items 7/8: this CPU's need_resched flag and stat counters are written on
// the CPU that runs the writer.
void CheckPerCpuFlagsAndStats()
{
    EveryWindow("SetNeedResched", [&] { sched::SetNeedResched(); }, [&] { return true; });

    bool took = false;
    EveryWindow(
        "TakeNeedResched",
        [&]
        {
            sim::g_cpus[1].need_resched.value = true; // the peer's own request
            took = sched::TakeNeedResched();
        },
        [&] { return !took && sim::g_cpus[1].need_resched.value; });

    EveryWindow(
        "SchedCpuIncLive", [&] { sched::SchedCpuIncLive(); },
        [&] { return sim::g_cpus[0].sched_tasks_live.value + sim::g_cpus[1].sched_tasks_live.value == 1; });
}
} // namespace

int main()
{
    CheckAddressSpaceCurrent();
    CheckCancellation();
    CheckSyscallAccounting();
    CheckTakeUserWork();
    CheckKernelStackPublish();
    CheckPerCpuFlagsAndStats();
    return duetos_host_test::finish_main("sched_percpu_pinned_w2p");
}
