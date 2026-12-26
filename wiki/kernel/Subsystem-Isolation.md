# Subsystem Isolation (DO NOT VIOLATE)

> **Audience:** Kernel hackers, subsystem authors, userland DLL authors
>
> **Execution context:** N/A (architectural rule)
>
> **Maturity:** Stable doctrine — violations are bugs even if they compile

## Overview

**Win32 and Linux subsystems are facades for executing PE/ELF binaries.
They never drive DuetOS.** The DuetOS kernel — its capability set,
scheduler, address-space ledger, filesystem mediation, and IPC — is
the authority on every effect a guest binary can have on the system.
NT and Linux thunks translate ABI shapes; they don't reach past the
syscall boundary.

## The Six Concrete Rules

Every subsystem TU and userland DLL must follow these:

1. **No subsystem code mutates DuetOS state without going through a
   kernel-mediated, cap-gated syscall.** A Win32 PE that wants to
   write a file goes through `SYS_FILE_WRITE` (kCapFsWrite). A Linux
   binary that wants to spawn a thread goes through
   `SYS_THREAD_CREATE` (kCapSpawnThread). The thunk does not get to
   skip the gate.

2. **Auth and privilege are kernel-owned.** Effective authority is
   durable `Process::caps` plus unexpired broker leases, masked by a
   monotonic `cap_ceiling` and serialized by `Process::cap_lock`.
   Kernel cap gates consume only `ProcessCapsSnapshot` /
   `ProcessHasCap`. Win32 token adjustment may reversibly disable a
   live bit, permanently remove it from the ceiling, or request a
   positive-duration broker lease; it never mutates capability storage
   directly. SeBackup and SeRestore are flags beside the file
   capabilities: only their permanent removal lowers authority. Integrity levels and ACL-shaped probes remain facades.

3. **Userland DLLs (`userland/libs/*`) are freestanding.** They do not
   include kernel headers and they do not assume kernel internals.
   They issue syscalls and trust the kernel's return.

4. **In-kernel subsystem code (`kernel/subsystems/win32/`,
   `kernel/subsystems/linux/`) routes through public kernel APIs
   (`mm::*`, `sched::*`, `fs::routing::*`, `core::Cap*`).** It does
   not mutate kernel-internal data structures (regions tables,
   runqueues, capability bitsets) directly.

5. **No subsystem-to-subsystem coupling.** Win32 doesn't call Linux,
   Linux doesn't call Win32. They both call the kernel.

6. **One source of truth per resource.** One TCP stack, one VFS, one
   registry, one window manager — each reachable from multiple ABI
   front-ends, but with one kernel-owned implementation.

## The Reviewable Signal

> Could a malicious PE / ELF use this path to do something a native
> DuetOS process couldn't?

If yes, **the gate is wrong, not the workload**.

## Why This Rule Exists

Two parallel TCP stacks (one for DuetOS, one for "Windows") is how
operating systems rot. Two parallel VFSes, two parallel registries,
two parallel compositors — each pair is its own consistency-bug
generator and its own threat-modelling burden.

DuetOS has **one** of each. The Win32 surface is a translator that
adapts the Win32 ABI shape to the same kernel call a native program
would make. The Linux surface is the same shape for ELF + Linux ABI.

## What This Permits / Forbids

| Action | OK? |
|--------|-----|
| A `ws2_32` source file calls `SYS_SOCKET_OP` (`kSockOpSendto`) | Yes |
| A `ws2_32` source file peeks at the kernel's TCP control block | **No** — out of reach by construction |
| A win32 in-kernel TU calls `fs::routing::WriteForProcess` | Yes |
| A win32 in-kernel TU writes directly to a kernel file-table entry | **No** — must go through `fs::routing::*` |
| A win32 in-kernel TU calls into a linux in-kernel TU | **No** — both must go through the kernel API they share (e.g. `duetos::ipc::Pipe*` in `kernel/ipc/pipe_pool.h`, enforced by `tools/test/test-subsystem-isolation-pipe-contract.py`) |
| Adding a "Windows tcp socket" implementation parallel to the kernel one | **No** — one TCP stack, period |

## Repository Audit Checklist

When reviewing a patch that touches `kernel/subsystems/*` or
`userland/libs/*`:

- Does any new state-mutating call skip the cap gate?
- Does the userland DLL `#include` anything from `kernel/`?
- Does the in-kernel subsystem code read or write a kernel-internal
  data structure (anything not exported by `mm::*`, `sched::*`,
  `fs::routing::*`, `core::Cap*`)?
- Is there a Win32-shaped ACL/integrity surface that pretends to gate
  something, or token code that mutates capability storage directly?
  ACL/integrity probes stay facades; token enable/disable/remove must
  route through the kernel capability helpers and broker.
- Does a process spawn copy temporary lease authority into the child?
  Leases may authorize an operation but never become durable child caps.
- Does a new path reach another process's memory, threads, fds or signals
  on `kCapDebug` alone? `kCapDebug` is never a total cap: a foreign
  handle consumer must call `core::ProcessMayDebug(caller, target)` at
  open and at every use (target effective caps and ceiling must be
  subsets of the caller's), or carry a
  `// debug-access: not-required (<reason>)` marker.
  `tools/test/test-debug-handle-authority-contract.py` enforces both.
- Is a machine-wide rendezvous namespace (SysV key, mq name, named
  object) shared across ResourceDomains? Linux SysV/POSIX IPC namespaces
  are ResourceDomain-scoped, the same model as Win32 named kobjects.
- Is a new stack (TCP, VFS, registry, compositor) being introduced
  parallel to the existing one?
- Does the patch construct `fs::SystemFileWriteScope`? Only the kernel's
  own system-file writers may (guard, TPM baseline, installer / updater).
  Without it, every FAT32 mutator refuses the system-reserved paths
  (`/boot/**`, `GUARD.DAT`, `TPMBASE.DAT`, ...; see
  [FAT32](../filesystem/FAT32.md#system-reserved-paths-enforced-inside-the-mutators)),
  whichever front-end calls it. A subsystem that takes the scope hands a
  guest binary the boot chain. `test_system_reserved_w2r` fails the build
  when a TU under `kernel/subsystems/`, `kernel/syscall/` or
  `fs/file_route.cpp` mentions it.

If a violation makes it past review, fix the underlying gate — do
not extend the violation. The reviewable test is "could a malicious
PE / ELF use this path to do something a native DuetOS process
couldn't?" If yes, the gate is wrong.

## Related Pages

- [Capabilities](../security/Capabilities.md) — the kernel's source of
  truth for privilege
- [Sandboxing](../security/Sandboxing.md) — how the five walls compose
- [Win32 PE Subsystem](../subsystems/Win32-PE-Subsystem.md)
- [Linux ABI](../subsystems/Linux-ABI.md)
- [Process Model](Process-Model.md)
