#pragma once

/*
 * Host stand-in for kernel/mm/kstack.h: the real header, with the base of the
 * kernel-stack arena as a variable. A host thread cannot run at the kernel's
 * address, so web/stack_guard.h would never see a kernel stack; with this the
 * test puts one real 128 KiB slot wherever the host gave it memory, and the
 * code under test measures it as it does in the kernel.
 *
 * Put tests/host/kstack_shim ahead of kernel/ on the include path of EVERY
 * source of the target.
 */

#define kKernelStackArenaBase kKernelStackArenaBaseReal
#include "../../../../kernel/mm/kstack.h"
#undef kKernelStackArenaBase

namespace duetos::mm
{
extern u64 kKernelStackArenaBase; // defined by the test
} // namespace duetos::mm
