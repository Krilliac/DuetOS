#pragma once

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/traps.h"
#include "cpu/critical.h"
#include "cpu/percpu.h"
#include "sched/sched.h"
#include "util/types.h"

namespace duetos::sched
{

/// Runs a scope of a system call with interrupts on. Both entry paths (the
/// int 0x80 interrupt gate, and SYSCALL through SFMASK) arrive with IF=0, so
/// long work, or work that waits for an IPI from another CPU, has to open a
/// window. The task can be preempted and moved to another CPU inside it.
///
/// Does nothing when IF is already 1, and when interrupts must stay off: a
/// spinlock or critical section is held, an IRQ, NMI or IST frame is active,
/// or there is no task yet. The incoming IF is restored on scope exit, as the
/// return stubs expect.
///
/// Context: task. Belongs to the task that made it; not copyable.
class ScopedTaskIrqEnable
{
  public:
    ScopedTaskIrqEnable()
    {
        const bool was_enabled = (arch::ReadRflags() & kRflagsIf) != 0;
        if (!was_enabled && CanEnableInterrupts())
        {
            arch::Sti();
            m_enabled_here = true;
        }
    }

    ~ScopedTaskIrqEnable()
    {
        if (m_enabled_here)
        {
            arch::Cli();
        }
    }

    ScopedTaskIrqEnable(const ScopedTaskIrqEnable&) = delete;
    ScopedTaskIrqEnable& operator=(const ScopedTaskIrqEnable&) = delete;

  private:
    static constexpr u64 kRflagsIf = 1ULL << 9;

    static bool CanEnableInterrupts()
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

    bool m_enabled_here = false;
};

} // namespace duetos::sched
