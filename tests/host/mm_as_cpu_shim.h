#pragma once

// Forced into every file of a host_as_world() test, after mm_host_cpu_shim.h.
// CurrentCpuPinned masks interrupts with a raw cli, which faults in user mode;
// the kernel's class is renamed away here and replaced by one that only reads
// the test's PerCpu.
#define CurrentCpuPinned KernelCurrentCpuPinnedNotForHost
#include "cpu/percpu.h"
#undef CurrentCpuPinned

namespace duetos::cpu
{
class CurrentCpuPinned
{
  public:
    CurrentCpuPinned() : m_cpu(CurrentCpu()) {}
    CurrentCpuPinned(const CurrentCpuPinned&) = delete;
    CurrentCpuPinned& operator=(const CurrentCpuPinned&) = delete;
    PerCpu* Get() const { return m_cpu; }
    PerCpu* operator->() const { return m_cpu; }

  private:
    PerCpu* m_cpu;
};
} // namespace duetos::cpu
