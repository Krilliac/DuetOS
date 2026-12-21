#pragma once

/*
 * DuetOS - opt-in runtime probe for compat-mode SYSCALL (IA32_CSTAR, x86_64).
 * Boot cmdline `cstar_probe=compat`.
 *
 * Verifies IA32_CSTAR (0xC0000083) holds a canonical higher-half address and,
 * on AMD CPUs (including KVM on AMD hosts), spawns a sandboxed ring-3 process
 * that far-jumps to kUserCode32Selector (0x3B) with SS = kUserData32Selector
 * (0x43) and executes `syscall`:
 *   1. Valid stack, sentinel GPRs, DF=1, non-zero user GS_BASE -> must return
 *      RAX = -ENOSYS (-38) with SS=0x43, GPRs, RSP, DF=1, IF=1, and GS_BASE
 *      intact.
 *   2. Unmapped RSP = 0 -> must return RAX = -ENOSYS with RSP = 0 and GS_BASE
 *      intact (proves the kernel never trusts or pushes onto caller RSP/GS).
 *
 * On non-AMD CPUs (Intel raises #UD for compat-mode SYSCALL), the probe checks
 * the IA32_CSTAR MSR and reports non-amd-skip without triggering a deliberate
 * ring-3 #UD kill.
 *
 * Thread affinity: CstarCompatProbeRunIfRequested runs on the boot task (task
 * context, may sleep), invoked from VaCeilingProbeRunIfRequested. Runs at most
 * once per boot. Ownership matches va_ceiling_probe.cpp.
 */

namespace duetos::arch
{

void CstarCompatProbeRunIfRequested();

} // namespace duetos::arch
