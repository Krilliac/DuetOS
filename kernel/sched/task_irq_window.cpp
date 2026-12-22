#include "sched/task_irq_window.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/traps.h"
#include "cpu/critical.h"
#include "cpu/percpu.h"
#include "sched/sched.h"

namespace duetos::sched
{

namespace
{
// IF is off when this runs, so the per-CPU reads cannot straddle a migration.
bool TaskMayEnableIrqs()
{
    if (!cpu::BspInstalled() || CurrentTask() == nullptr)
    {
        return false;
    }
    if (cpu::CriticalNesting() != 0 || arch::HardIrqNestDepth() != 0 || arch::NmiIstNestDepth() != 0)
    {
        return false;
    }
    const cpu::PerCpu* self = cpu::CurrentCpu();
    return self != nullptr && self->held_locks_count == 0;
}
} // namespace

TaskIrqWindow::TaskIrqWindow()
{
    constexpr u64 kRflagsIf = 1ULL << 9;
    if ((arch::ReadRflags() & kRflagsIf) == 0 && TaskMayEnableIrqs())
    {
        arch::Sti();
        m_enabled_here = true;
    }
}

TaskIrqWindow::~TaskIrqWindow()
{
    if (m_enabled_here)
    {
        arch::Cli();
    }
}

} // namespace duetos::sched
