// w2p (review fix): mm::AddressSpaceActivate must keep CR3, PerCpu::current_as
// and every AddressSpace's active_cpu_mask bit describing the SAME CPU when it
// is called from task context with IF=1 (AddressSpaceRelease's "switch away
// from a dying AS" leg) and the caller is preempted and stolen mid-call.
//
// Unpinned, the function resolved CPU A, a preempt + steal moved the caller
// to CPU B, and the rest of the body wrote CR3 on B while clearing A's bit
// from the AS that A had just switched to. A later TLB shootdown then skipped
// A and stale translations survived frame reuse.
//
// The fixture compiles the production AddressSpaceActivate against a
// two-CPU model whose switch-in activates the incoming task's AS the way the
// scheduler does and fires a preempt + migrate at each IF=1 interrupt window
// the function opens, then checks per CPU: CR3 == pml4(current_as), and for
// each AS the mask bit for a CPU is set iff that CPU's current_as is that AS.
// Unpinned (RED), windows open between every step of the body. Pinned
// (GREEN), the only window is the pin destructor's sti after the last
// write, so the GREEN run exercises exactly one migration per call and
// proves it lands after the state is already coherent. AddressSpaceRelease's
// pin around the same call is not modelled here (its body depends on the
// region table, frame allocator and shootdown); its KASSERT is the runtime
// check for that site.
#include "host_test_helper.h"

#include "util/types.h"

#include <cstdio>

namespace duetos
{
namespace mm
{
using PhysAddr = u64;
struct AddressSpace
{
    PhysAddr pml4_phys;
    volatile u32 active_cpu_mask;
};
constexpr PhysAddr kBootPml4 = 0x1000;
PhysAddr BootPml4Phys()
{
    return kBootPml4;
}
} // namespace mm

namespace sched
{
struct Task
{
    mm::AddressSpace* as;
};
} // namespace sched

namespace cpu
{
struct PerCpu
{
    u32 cpu_id;
    sched::Task* current_task;
    mm::AddressSpace* current_as;
    mm::PhysAddr cr3;
};
} // namespace cpu

namespace sim
{
bool g_if = true;
u32 g_running_cpu = 0;
cpu::PerCpu g_cpus[2] = {};
sched::Task* g_actual = nullptr;
sched::Task* g_switch_in = nullptr;
int g_fire_at = -1;
int g_windows = 0;
int g_migrations = 0;

// The scheduler's switch-in (already pinned, IF=0): publish the new bit,
// load CR3, retire the old bit.
void SwitchIn(u32 c, sched::Task* t)
{
    cpu::PerCpu& p = sim::g_cpus[c];
    mm::AddressSpace* const next = (t != nullptr) ? t->as : nullptr;
    p.current_task = t;
    if (p.current_as == next)
    {
        return;
    }
    const u32 bit = 1u << c;
    if (next != nullptr)
    {
        next->active_cpu_mask |= bit;
    }
    p.cr3 = (next != nullptr) ? next->pml4_phys : mm::kBootPml4;
    if (p.current_as != nullptr)
    {
        p.current_as->active_cpu_mask &= ~bit;
    }
    p.current_as = next;
}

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
PerCpu* CurrentCpu()
{
    PerCpu* p = &sim::g_cpus[sim::g_running_cpu];
    sim::IrqWindow();
    return p;
}

class CurrentCpuPinned
{
  public:
    CurrentCpuPinned() : m_restore_if(sim::g_if)
    {
        sim::g_if = false;
        m_cpu = CurrentCpu();
    }
    ~CurrentCpuPinned()
    {
        if (m_restore_if)
        {
            sim::g_if = true;
            sim::IrqWindow();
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

namespace arch
{
void WriteCr3(mm::PhysAddr cr3)
{
    sim::g_cpus[sim::g_running_cpu].cr3 = cr3;
}
void KptiNoteUserTlbFlush() {}
} // namespace arch

namespace mm
{
struct Cr3SwitchCounter // stands in for util::SatAtomicU64 (only ++ is used)
{
    u64 value;
    void operator++() { ++value; }
};
Cr3SwitchCounter g_cr3_switches{0};
#include "w2p_as_activate.inc"
} // namespace mm
} // namespace duetos

namespace
{
using duetos::u32;
using duetos::mm::AddressSpace;
using duetos::sched::Task;
namespace sim = duetos::sim;

bool Coherent(const AddressSpace* const* spaces, u32 count)
{
    bool ok = true;
    for (u32 c = 0; c < 2; ++c)
    {
        const auto& p = sim::g_cpus[c];
        const auto want_cr3 = (p.current_as != nullptr) ? p.current_as->pml4_phys : duetos::mm::kBootPml4;
        ok = ok && p.cr3 == want_cr3;
        for (u32 i = 0; i < count; ++i)
        {
            const bool bit = (spaces[i]->active_cpu_mask & (1u << c)) != 0;
            ok = ok && bit == (p.current_as == spaces[i]);
        }
    }
    return ok;
}

// A task running on AS `proc` switches its CPU to the kernel AS (the
// AddressSpaceRelease leg) with IF=1; another task on AS `other` takes the
// CPU it leaves, the peer CPU was idle on the kernel AS.
void CheckActivateFromTaskContext()
{
    int fired = 0;
    for (int fire = 0; fire < 16; ++fire)
    {
        AddressSpace proc{0x20000, 0};
        AddressSpace other{0x30000, 0};
        Task self{&proc};
        Task intruder{&other};
        Task idle{nullptr};
        sim::g_cpus[0] = duetos::cpu::PerCpu{0, nullptr, nullptr, duetos::mm::kBootPml4};
        sim::g_cpus[1] = duetos::cpu::PerCpu{1, nullptr, nullptr, duetos::mm::kBootPml4};
        sim::SwitchIn(0, &self);
        sim::SwitchIn(1, &idle);
        sim::g_if = true;
        sim::g_running_cpu = 0;
        sim::g_actual = &self;
        sim::g_switch_in = &intruder;
        sim::g_fire_at = fire;
        sim::g_windows = 0;
        sim::g_migrations = 0;

        duetos::mm::AddressSpaceActivate(nullptr);

        const AddressSpace* spaces[] = {&proc, &other};
        const bool ok = Coherent(spaces, 2);
        if (!ok)
        {
            std::fprintf(stderr, "AddressSpaceActivate: window %d left CR3/current_as/mask incoherent\n", fire);
        }
        EXPECT_TRUE(ok);
        EXPECT_TRUE(sim::g_if);
        if (sim::g_migrations == 0)
        {
            break;
        }
        ++fired;
    }
    std::printf("AddressSpaceActivate: %d migration window(s) exercised\n", fired);
    EXPECT_TRUE(fired >= 1);
}
} // namespace

int main()
{
    CheckActivateFromTaskContext();
    return duetos_host_test::finish_main("as_activate_pinned_w2p");
}
