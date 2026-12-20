#pragma once

// Host shim for kernel/arch/x86_64/cpu.h, used by
// test_lg_shell_loadtest_lifetime (which includes shell_loadtest.cpp).
// The real header is privileged inline asm (cli/sti/in/out/cr/msr);
// executing any of it in a host process faults. Reuse the fuzz harness
// shim, which mirrors every inline function of the real header with a
// host-safe body (cli/sti are no-ops).
#include "../../../../fuzz/host_shim/arch/x86_64/cpu.h"
