// sched::TaskIrqWindow for host tests that do not model the interrupt flag
// (tests/host/test_irq_off_windows.cpp runs the real one).
#include "sched/task_irq_window.h"

namespace duetos::sched
{
TaskIrqWindow::TaskIrqWindow() = default;
TaskIrqWindow::~TaskIrqWindow()
{
    m_enabled_here = false; // the only use here; clang rejects an unused private field
}
} // namespace duetos::sched
