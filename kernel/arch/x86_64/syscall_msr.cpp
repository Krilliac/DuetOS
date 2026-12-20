/*
 * DuetOS — SYSCALL-instruction ABI gate.
 *
 * One SYSCALL entry stub exists: `linux_syscall_entry`
 * (kernel/subsystems/linux/syscall_entry.S). linux::SyscallInit on
 * the BSP and the AP MSR setup in smp.cpp both write it to MSR_LSTAR,
 * and nothing rewrites LSTAR afterwards. The runtime checker's LSTAR
 * baseline treats any other value as a hijack and heals it.
 *
 * An earlier design kept a second stub (`native_syscall_entry`) and a
 * `SyscallRetargetForAbi` helper meant to flip LSTAR per task on
 * ABI-crossing context switches. It was never wired: the retarget
 * would fight the runtime checker, exec flips `abi_flavor` without a
 * context switch, and native code and the Win32 DLLs must use the DPL3
 * `int 0x80` gate (tools/test/test-win32-dll-no-syscall-instr-contract.py
 * fails on a `syscall` instruction in their sources). Both were deleted
 * by design.
 *
 * What remains is the policy: the SYSCALL instruction is a Linux-ABI
 * gate. LinuxSyscallDispatch asks `SyscallInstrAbiPermitted` before
 * it runs any handler and returns -ENOSYS to every other caller, so a
 * native or Win32 process that executes `syscall` (for example a PE
 * issuing direct NT system calls, whose numbers would otherwise alias
 * Linux ones) gets no side effect.
 *
 * GAP: this is the 64-bit (IA32_LSTAR) path only. IA32_CSTAR, the
 * compat-mode SYSCALL target, is never programmed; on AMD a ring-3
 * far jump to the 32-bit user code segment followed by `syscall`
 * enters ring 0 at CSTAR and never reaches this gate. See Roadmap
 * "Compat-mode SYSCALL (IA32_CSTAR) has no entry".
 */

#include "arch/x86_64/syscall_msr.h"

#include "proc/process.h"
#include "util/types.h"

namespace duetos::arch
{

bool SyscallInstrAbiPermitted(const core::Process* proc)
{
    if (proc == nullptr)
    {
        return false;
    }
    const u8 abi = __atomic_load_n(&proc->abi_flavor, __ATOMIC_RELAXED);
    return abi == core::kAbiLinux;
}

} // namespace duetos::arch
