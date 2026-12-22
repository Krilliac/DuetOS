#pragma once

/*
 * Win32 / Linux subprocess spawn entry point. Backs
 * kernel32.CreateProcessA / CreateProcessW + (eventually)
 * NtCreateUserProcess once ProcessParameters parsing lands.
 *
 * SYS_PROCESS_SPAWN signature:
 *   rdi = const char* user_path  (NUL-terminated; "/disk/<idx>/<rest>")
 *   rsi = u64 flags              (reserved; 0)
 * Returns the new process's PID on success, -1 on failure.
 *
 * Cap-gated on kCapSpawnThread.
 */

#include "util/types.h"

namespace duetos::subsystems::win32
{

inline constexpr u64 kProcessSpawnFlagHasCmdline = 1ULL << 0;
inline constexpr u64 kProcessSpawnFlagSuspended = 1ULL << 1;
inline constexpr u64 kProcessSpawnFlagHasCwd = 1ULL << 2;
inline constexpr u64 kProcessSpawnFlagOutThread = 1ULL << 3;
// Install a retained Win32ProcessHandle for the child into the caller before
// the child is published (closing the race where a short-lived child is reaped
// before a post-spawn `SYS_PROCESS_OPEN(pid)`); a full handle table aborts the
// spawn. So does a full foreign-thread table for Suspended | OutThread, since
// only hThread can start such a child (a running spawn then reports
// thread_handle 0). The flags select the layout written to `user_out_thread`:
//   OutThread               {u64 thread_handle, u64 thread_id}
//   OutProcess              {u64 process_handle}
//   OutThread | OutProcess  {u64 thread_handle, u64 thread_id, u64 process_handle}
// The pointer is zero-filled before the spawn, so a bad pointer creates no
// child; a later copy-out fault closes the process handle and thread row.
// The process handle may query and terminate the child, and the thread handle
// may resume it, without kCapDebug.
inline constexpr u64 kProcessSpawnFlagOutProcess = 1ULL << 4;
// SEC-008 least-privilege launch: intersect inherited capabilities and ceiling
// with `core::CapSetUserLaunch()` (`{kCapSerialConsole, kCapFsRead,
// kCapSpawnThread}`, withholding `kCapFsWrite`, `kCapDebug`, `kCapDiag`, etc.)
// and bind the child's namespace root to `fs::RamfsSandboxRoot()`, matching
// every other untrusted disk-binary launcher.
inline constexpr u64 kProcessSpawnFlagLeastPriv = 1ULL << 5;
// Force ELF64 targets onto the Linux x86_64 `syscall` ABI (`SpawnElfLinux`,
// `kAbiLinux`) even when static `EI_OSABI == ELFOSABI_SYSV` and no `PT_INTERP`
// header is present (e.g. `linuxexec` stages in `usershell`). Rejects PE images.
inline constexpr u64 kProcessSpawnFlagLinuxAbi = 1ULL << 6;

i64 SysProcessSpawn(u64 user_path, u64 flags, u64 user_cmdline = 0);

/*
 * SYS_PROCESS_SPAWN_EX — extended spawn carrying inheritable
 * stdio handles across Win32 PE, DuetOS Native ELF, and Linux ELF
 * children. The bundle pointer (rdx) may be 0 — equivalent to
 * SYS_PROCESS_SPAWN with no inheritance.
 *
 * Inheritance & subsystem isolation:
 *   - Pipe-backed handles retain their kernel `duetos::ipc` pipe-pool
 *     ends across spawn and attach onto the child solely via
 *     `core::SpawnAttachPipeStdio` (`linux_fds[0..2]` for `kAbiLinux`,
 *     `win32_handles[]` + `std_handles[0..2]` for `kAbiNative`) with
 *     zero Linux-subsystem coupling.
 *   - File-backed (Fat32 / Ramfs / DuetFs / RamVol) handles duplicate
 *     by value onto `kAbiNative` children via `fs::routing::DuplicateForChild`.
 *   - Any invalid handle, wrong pipe end direction, or unsupported
 *     kind aborts the spawn cleanly with -1.
 */
i64 SysProcessSpawnEx(u64 user_path, u64 flags, u64 user_stdio_bundle, u64 user_cmdline = 0, u64 user_cwd = 0,
                      u64 user_out_thread = 0);

} // namespace duetos::subsystems::win32
