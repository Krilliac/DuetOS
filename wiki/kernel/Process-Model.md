# Process Model

> **Audience:** Kernel hackers, subsystem authors
>
> **Execution context:** Kernel — `core::Process` lifecycle
>
> **Maturity:** v0 stable

## Overview

`core::Process` is the unit that owns user-visible state: a private
`mm::AddressSpace`, a `CapSet` (u64 bitmask of privileges), pid, name,
VFS root, frame budget, and CPU-tick budget. Every ring-3-bound `Task`
belongs to exactly one Process; kernel-only Tasks keep
`process == nullptr`.

The scheduler caches `process->as` on the `Task` so the CR3 flip on
context switch remains a single pointer load.

## Files

- `kernel/proc/process.{h,cpp}` — `Process`, `CapSet`, `CapSetEmpty`,
  `CapSetTrusted`, `ProcessCreate / Retain / Release`, `CurrentProcess`,
  `CapName`.
- `kernel/proc/process.h` — `Process::root` (per-process VFS root).
- `kernel/sched/sched.{h,cpp}` — `Task::process` pointer,
  `SchedCreateUser(..., core::Process*)`, `TaskProcess(Task*)`.
- `kernel/syscall/syscall.cpp` + `cap_gate.cpp` — every privileged syscall
  gate checks `ProcessCapsSnapshot()` before proceeding: durable caps plus
  live leases, masked by the grant ceiling.

## Lifecycle

1. **Create**: `ProcessCreate(name, as, caps, root, user_code_va,
   user_stack_va, tick_budget, cap_ceiling)` allocates the `Process` around
   an `mm::AddressSpace` the caller built, sets caps, and assigns a pid.
2. **Spawn task**: `SchedCreateUser(entry, arg, name, process)` makes
   a ring-3 task whose `Task::process` points back. Multi-threaded
   processes share one `Process` across many `Task`s.
3. **Refcount**: `ProcessRetain` / `ProcessRelease`. The reaper calls
   `ProcessRelease` on each task death.
4. **Exiting**: at last-task exit, `TeardownProcessRuntimeResources`
   releases the handle tables, sockets and address space. The AS destructor
   unmaps every user-half page and returns frames. If another task still holds
   a short reference on the address space, the reaper leaves the process Exiting
   with its resources, keeps reaping others, and retries on each pass
   (`ProcessDeferExitFromReaper`, `ProcessRetryDeferredExitsFromReaper`).
5. **Exited**: the `Process` record stays for waiters and other handle
   holders until the last reference drops; then `ProcessRelease` frees it.

### Exit-time reclamation

Last-task exit is where everything the guest holds out of a
**kernel-wide, fixed-size** pool is reclaimed — a slot leaked there is not
a per-process leak, it is gone for the rest of the boot.
`TeardownProcessRuntimeResources` therefore drains these tables:

| Table | Owns | Released via |
|-------|------|--------------|
| `win32_section_views[8]` | one section-pool ref per mapped view | `SectionUnmap` + `SectionRelease` — **before** `AddressSpaceRelease`, which cannot see views (they are borrowed pages with no AS region entry) |
| `linux_fds[16]` | one ref on a shared open-file description (64 global OFD slots) | `LinuxFdClose` — **before** `HandleTableDrain`, so KFile teardown stays on its normal path |
| `linux_fd_reserved` | none: a count of free slots promised to opens in progress (`LinuxFdReserve`) | `LinuxFdBindLowest` or `LinuxFdPreparedRelease` in the opening task |
| `kobj_handles` | KMutex / KEvent / KSemaphore / IOCP / KFile | `HandleTableDrain` |
| kernel sockets | pool slot + bound port | `SocketReleaseByOwner` |
| `win32_handles[16]` | pipe-pool ref (Pipe slots only; FS slots own nothing) | `fs::routing::CloseForProcess` |
| `win32_section_handles[8]` | one section-pool ref per open handle | `SectionRelease` |
| `win32_dirs[8]` | KMalloc'd directory snapshot | `KFree` |

`win32_reg_handles[]` (borrowed `RegKey*`) and `win32_foreign_threads[]`
(an immutable TID) own nothing and need no drain.

**`win32_proc_handles[8]`** is not in that table because it is dropped
first. Each slot holds a `ProcessRetain` on its target, and
`Process::refcount` is live tasks *plus* handle holders. `NtOpenProcess`
does not refuse the caller's own pid, so a self-handle would pin a process
forever and a mutual pair would form a cycle. The drop therefore runs at
**last-task exit**: `core::ProcessDropOwnedProcessHandles`, once
`sched::SchedCountLiveTasksForProcess` reaches 0. The teardown also calls
it idempotently early on. `win32_proc_handles` uses an
IRQ-safe owner lock: lookups take a target reference before dropping that
lock, and close/drain detach rows under it before releasing. Owner Jobs
drain at the last-task boundary, `SpawnEx` installs inherited stdio before
the child task becomes runnable, and `KMutexAbandonOwnedByTask`
force-releases mutexes held by a dying task (`WAIT_ABANDONED`, pinned by
`tests/host/test_vmap_mutex_ofd_wave11.cpp`).

Local and foreign Win32 thread-handle rows (`win32_thread_lock`) store the
scheduler's immutable, non-reused TID rather than a raw `Task*` and resolve
through the scheduler's locked task-lifetime boundary, with per-row
generations preventing creator-cleanup ABA and a separate completion bit
making an exit code of `STILL_ACTIVE` (259) waitable. Process-wide kill is
linearized with spawn via a per-process monotonic Task-publication
tombstone checked under `g_sched_lock`. `tools/test/check-handle-bands.py`
enforces that every declared `kWin32*Base` / `kJobHandleBase` band is
handled in both `DoFileClose` and `ProcessRelease` (or explicitly
exempted).

One consequence at the syscall surface: `NtMapViewOfSection` now returns
`STATUS_NO_MEMORY` when the target's 8-entry view table is full, rather
than installing a view whose reference nothing could ever drop.

## Process Spawn

`kernel/proc/spawn.{h,cpp}` is the actual process-creation entry
surface — the place that ties an image's bytes to a fresh `Process`,
an `AddressSpace`, and a queued ring-3 task. Three entry points, one
per image flavour, all sharing the same parse → AS → `ProcessCreate`
→ `SchedCreateUser` pipeline and the same contract (return the new pid
on success, `0` on any failure, with all partial state unwound through
`AddressSpaceRelease`):

```cpp
u64 SpawnElfFile (const char* name, const u8* elf_bytes, u64 elf_len, ...);
u64 SpawnElfLinux(const char* name, const u8* elf_bytes, u64 elf_len, ...);
u64 SpawnPeFile  (const char* name, const u8* pe_bytes,  u64 pe_len,  ...);
```

- **`SpawnElfFile`** loads a native ELF via `ElfLoad` (see
  [Loader](Loader.md#elf64-loader)). It auto-detects Linux-ABI images
  by their `EI_OSABI` byte (`ELFOSABI_LINUX` = 3) and delegates to
  `SpawnElfLinux` so the task's syscall dispatch lands on the Linux
  dispatcher.
- **`SpawnElfLinux`** is the Linux-ABI twin: same load pipeline, but
  flips `Process::abi_flavor = kAbiLinux` so ring-3 `syscall`
  instructions route through `MSR_LSTAR` (the Linux dispatcher) rather
  than the native `int 0x80` path, and seeds `linux_brk_{base,current}`
  + `linux_mmap_cursor`. `syscall` is a Linux-ABI-only gate: a native or
  Win32 process that executes it in 64-bit mode gets -ENOSYS and no
  handler runs (`arch::SyscallInstrAbiPermitted`), so native code and the
  Win32 DLLs use `int 0x80`
  (`tools/test/test-win32-dll-no-syscall-instr-contract.py`). Compat-mode
  SYSCALL (`IA32_CSTAR`, AMD; Intel raises `#UD`) routes to
  `cstar_compat_syscall_entry` (`arch/x86_64/cstar_entry.S`), which
  switches stacks KPTI-safely and unconditionally returns `-ENOSYS` via
  `iretq` to `0x3B` / `0x43`.
- **`SpawnPeFile`** loads a PE/COFF image via the v0 PE loader. It
  pre-loads the standard Win32 DLL set into the new AS before `PeLoad`
  runs so `ResolveImports` can consult their export tables.

## Service Manager (init / supervisor)

`kernel/core/service.{h,cpp}` is the kernel-resident init equivalent. It
owns a single declarative manifest of nine userland programs
(`usershell`, `hello_native`, `nat_calc`, `nat_sysinfo`, `duet-pkg`,
`netd`, `netd_probe`, `pty_probe`, `duet-term`; `duet-term` is not
autostarted) — replacing the hand-unrolled `SpawnElfFile` blocks that used
to live inline in `boot_bringup.cpp`. `ServiceManagerStartAll()` (called
from boot) spawns every `autostart` entry in manifest order through the
canonical `core::Spawn*File` API and starts the `svcmon` supervisor task.
Everything except `usershell` is a test program (the probes and the `netd`
echo daemon): `core/boot_optins.h` lets only a test build
(`kBootSelfTests`) start those at boot, so a release boot spawns no probe
and runs no demo daemon; the authenticated bootstrap activation pass, which
also carries `netd`, applies the same gate
(`reason=test-build-only` in its report). `svc start <name>` still starts
any of them. The supervisor:

- polls liveness via `SchedProcessAlive(pid)` to track each service's
  state (`Running` → `Exited`). This walks the scheduler's *all-tasks*
  registry, so a daemon parked in a blocking syscall (e.g. `netd` in
  `accept()`, `TaskState::Blocked` on a WaitQueue) correctly reads as
  alive — `SchedFindProcessByPid` only walks the runqueue/sleep/zombie
  lists and would mistake a healthy blocked daemon for a dead one.
  Monotonic PIDs mean a "not alive" verdict can never be a reused id;
- respawns `ServiceRestartPolicy::Always` services on exit with
  fault-domain-style crash-loop protection (≤ 5 respawns / 60 s, else
  `Failed`).

The `svc` shell command drives the set at runtime (`list` for any user;
`start`/`stop`/`restart <name>` admin-gated). A service the authenticated
service manifest governs (`netd`) gets capabilities and budgets no wider
than its row (`ResolveCompatLaunch` in `service.cpp`); the others keep the
trusted profile. All entries but one are oneshot (`Never`); **`netd`** — a resident TCP echo
server on 127.0.0.1:7777, loopback only (`userland/native-apps/netd`, using the native-libc BSD
socket wrappers in `duet/socket.h`) — is the first `Always` entry, so the
respawn path is exercised by a real resident process as well as by
`ServiceManagerSelfTest`'s crash-loop-rate-limiter unit test. `netd`
serves up to 4 clients at once from one thread: with no client it parks
in a blocking `accept()`; with clients it polls `SYS_SOCKET_OP`
POLL_EVENTS (14), calls non-blocking `duet_accept_nb()` (`kSockOpAcceptFlags` = 21,
`DUET_SOCK_ACCEPT_NONBLOCK` -> `-EAGAIN` if a pending peer reset between poll
and accept) when `FD_ACCEPT` is set, and only calls `recv`/`send` when the FD_*
bits say the call will not block, sleeping 10 ms after a pass with no
progress. A client with no progress for 30 s is closed and a fifth
connection is accepted and closed at once, so one silent client (or one
that never reads its echo) cannot starve the others. Known limits, each
a `// GAP:` in `netd.c` / `netd_serve_policy.h`: four peers that each
trickle a byte more often than every 30 s hold every slot, and later
clients are turned away (refused, not hung); while at least one client is
connected netd polls every 10 ms because the native ABI has no blocking
multi-socket wait; and if `FD_CLOSE` ever arrives without `FD_WRITE` on a
half-closed peer, netd falls back to its 8 KiB send budget. `netd_probe` holds a
silent connection open, requires the banner + echo round-trip on a
second one, requires the echo of data sent just before a half-close,
verifies `kSockOpAcceptFlags` (`[netd-probe] PASS (nonblocking-accept)`:
unknown flags -> `-EINVAL`, empty listener -> `-EAGAIN`, queued peer ->
accepted, drained listener -> `-EAGAIN`),
and then requires netd to close the silent connection by timeout (its
own PASS line, printed about 30 s later). It cannot check the
fifth-connection rejection: each loopback connection takes two kernel
pipes charged to the connecting process, and the per-process pipe quota
(`kPipePoolPerOwnerCap` = 8) stops one process at four concurrent
loopback connections. The hosted test `test_netd_serve_policy_w3s_e6`
pins the slot cap, the idle timeout, the wire-TCP half-close rule, and
the blocking/non-blocking accept policy.
So that a
crashed daemon can actually re-bind its port on respawn, kernel sockets
are now owner-stamped and reclaimed on process exit
(`SocketReleaseByOwner`, called from `TeardownProcessRuntimeResources`
when the last task exits). **Why
kernel-resident rather than
a `/sbin/init` ELF:** a userland PID-1 needs ring-3 process-spawns-process
plumbing that does not exist yet; the supervisor lives where the other
system services (heartbeat, selfthink, autonomic) already live, and a
future userland init can adopt the same manifest shape.

## Boot Output (trimmed example)

```
[proc] create pid=0x1 name="ring3-smoke-A" caps=0x2
[proc] create pid=0x2 name="ring3-smoke-B" caps=0x2
[proc] create pid=0x3 name="ring3-smoke-sandbox" caps=0x0
Hello from ring 3!           <- pid=1
Hello from ring 3!           <- pid=2
[sys] denied syscall=SYS_WRITE pid=0x3 cap=SerialConsole
[proc] destroy pid=0x1
[proc] destroy pid=0x2
[proc] destroy pid=0x3
```

The sandbox task hits the denial path on `SYS_WRITE` because it has
zero caps; clean exit follows because the user payload ignores the
return value.

## Sandboxing Walls

A process running with `CapSetEmpty` is bounded by **five orthogonal
walls**:

1. **Per-process address space** — private PML4, kernel half mirrored.
2. **Capability-gated syscalls** — the locked effective Process
   capability snapshot is checked at every privileged surface.
3. **VFS namespace jail** — `Process::root` rooted at a per-process
   subtree. The VFS walker rejects `..`; the Linux ABI resolves it
   inside the root before calling the walker.
4. **W^X enforcement** — `AddressSpaceMapUserPage` panics on
   write+execute combinations. `kPageGlobal` is also refused on user
   pages.
5. **Per-AS frame budget + per-process CPU tick budget** — bounded
   resource exhaustion.

See [Sandboxing](../security/Sandboxing.md) for the full layered story.

## Design Notes

- **Cap numbering is ABI.** Always add at the end of the enum; never
  reuse a retired number.
- **Empty cap set isn't `1 << kCapNone`.** `kCapNone = 0` is a
  sentinel; real caps start at bit 1.
- **Sentinel `kCapCount`** is the last enum entry, not a live cap;
  `CapSetTrusted` loops `[1 .. kCapCount)`.
- **Kernel threads have no Process.** SchedCreate leaves
  `t->process = nullptr`. Reaper's `process != nullptr` guard lets
  kernel threads (idle, reaper, workers, keyboard reader) fall
  through with no state change.

## Threading & Locking Model

- A `Process` is shared by all its ring-3 `Task`s, so per-process
  mutable state (the cap set is read-mostly after spawn; the Linux fd
  table, OFD pool, and VFS root are read/write) is protected by the
  process's own locks rather than a global one.
- Spawn (`SpawnElfFile` / `SpawnElfLinux` / `SpawnPeFile`) runs in the
  caller's task context. It allocates an `AddressSpace` and maps user
  pages before any second task can observe the process, so the load
  itself needs no cross-task synchronisation; the cleanup-on-failure
  path (`AddressSpaceRelease`) is single-owner.
- Refcounting (`ProcessRetain` / `ProcessRelease`) is the
  cross-context safe handle: the reaper releases on task death from a
  different context than the spawner, and the record is freed only when
  the last reference drops.

## Known Limits / GAPs

These carry live `// GAP:` markers in
[`kernel/proc/process.cpp`](../../kernel/proc/process.cpp):

- **Budgets are per process.** N concurrently running children hold N times
  the parent's remaining budget in aggregate; charging frames and ticks to
  the spawn-tree `ResourceDomain` would bound the tree.
- **Initial foreground grant.** A child of a foreground untrusted parent
  gets no initial foreground grant. The grant is also minted for spawns that
  are not user actions (a service restart, a helper, a child of a
  `kCapInput` holder), so such a process created while the user is idle can
  take the foreground once. A launch-context token would limit minting to
  user launches.

## Related Pages

- [Memory Management](Memory-Management.md) — owns AddressSpace
- [Scheduler](Scheduler.md) — owns Tasks
- [Capabilities](../security/Capabilities.md)
- [Sandboxing](../security/Sandboxing.md)
- [VFS](../filesystem/VFS.md) — per-process root
