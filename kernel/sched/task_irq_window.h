#pragma once

namespace duetos::sched
{

/*
 * A stretch of task-context work that runs with interrupts on.
 *
 * Every syscall entry masks IF (int 0x80 is an interrupt gate, SYSCALL clears
 * it through SFMASK) and nothing turns it on again, so a handler runs with
 * interrupts off from start to end. Dropping a spinlock does not help: the
 * release restores the caller's IF, which is 0. Code that does long work for a
 * program (console bytes, clearing pages, a TLB shootdown) holds one of these
 * around it.
 *
 * The constructor enables interrupts only when that is safe: a current task
 * exists and this CPU holds no spinlock, no critical section and no hardware
 * IRQ, NMI, #DF or #MC frame. Otherwise, and when IF is already on, the object
 * does nothing. The destructor restores IF=0, which the return stubs (swapgs +
 * iretq) rely on.
 *
 * A caller that masked interrupts with a bare arch::Cli() to protect state
 * looks the same as a syscall, so never open a window (or call code that does)
 * from such a region.
 *
 * Thread affinity: the constructing task, on its own stack; the task may be
 * preempted and may continue on another CPU while the window is open. Not
 * copyable. Nesting is harmless.
 */
class TaskIrqWindow
{
  public:
    TaskIrqWindow();
    ~TaskIrqWindow();
    TaskIrqWindow(const TaskIrqWindow&) = delete;
    TaskIrqWindow& operator=(const TaskIrqWindow&) = delete;

  private:
    bool m_enabled_here = false;
};

} // namespace duetos::sched
