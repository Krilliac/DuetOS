#pragma once

// Forced into every file of a host_mm_world() test (see mm_host_world.h).
// cli / sti fault in user mode, so the kernel's inline versions are renamed
// away here and replaced with no-ops before any kernel source uses them.
#define Cli KernelCliNotForHost
#define Sti KernelStiNotForHost
#include "arch/x86_64/cpu.h"
#undef Cli
#undef Sti

namespace duetos::arch
{
inline void Cli() {}
inline void Sti() {}
} // namespace duetos::arch
