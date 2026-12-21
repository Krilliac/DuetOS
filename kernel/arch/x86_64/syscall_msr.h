#pragma once

namespace duetos::core
{
struct Process;
} // namespace duetos::core

namespace duetos::arch
{

/// SYSCALL-instruction ABI gate.
///
/// MSR_LSTAR holds `linux_syscall_entry` on every CPU and is never
/// retargeted (see wiki/reference/Design-Decisions.md "SYSCALL is a
/// Linux-ABI-only gate"). The native DuetOS ABI and every Win32 DLL
/// must enter through the DPL3 `int 0x80` gate instead
/// (tools/test/test-win32-dll-no-syscall-instr-contract.py fails on a
/// `syscall` instruction in their sources). This predicate covers 64-bit
/// SYSCALL (IA32_LSTAR); compat-mode SYSCALL (IA32_CSTAR, AMD) enters
/// `cstar_compat_syscall_entry` (arch/x86_64/cstar_entry.S), which
/// unconditionally refuses with -ENOSYS via iretq.
/// Returns true only
/// for a process whose `abi_flavor` is `kAbiLinux`; a native or Win32
/// process, and a missing process, are refused so their `syscall` never
/// reaches a Linux handler with foreign register semantics.
///
/// Context: any CPU, any IRQ state; reads one byte of `*proc` with a
/// relaxed atomic load (exec may flip `abi_flavor` from another thread
/// of the same process). No allocation, no lock.
[[nodiscard]] bool SyscallInstrAbiPermitted(const core::Process* proc);

} // namespace duetos::arch
