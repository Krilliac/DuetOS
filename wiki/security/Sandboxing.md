# Sandboxing

> **Audience:** Security folks, kernel hackers
>
> **Execution context:** N/A (architectural composition)
>
> **Maturity:** v0 — five orthogonal walls live and verified

## Overview

> **The goal**: a malicious EXE must think its sandbox IS the entire
> OS, and must not be able to observe or affect anything outside its
> box.

That is the goal, not the current state: see
[What's Missing](#whats-missing).

A process running with `CapSetEmpty` is bounded by **five orthogonal
walls**, any one of which would be sufficient against a narrow class
of attack, and which compose so that compromising any single one does
not break the others. Plus an additional CPU-tick budget gate.

## The Five Walls

### 1. Per-process address space — `mm::AddressSpace`

Every user process owns a private PML4. Kernel-half PML4 entries
(256..511) are shared via copied PDPTs; user-half (0..255) is fully
private. A page not mapped in this AS's PML4 simply does not exist —
the CPU's page walker returns "not present" and any access from
ring 3 #PFs.

The malicious EXE can probe every byte of its 128 TiB canonical low
half and find only what we mapped. That's the "sandbox is the OS"
property at the MMU layer.

Files: `kernel/mm/address_space.{h,cpp}`.

### 2. Capability-gated syscalls — effective Process authority

Cap-gated syscalls check a bit in an effective Process snapshot before
proceeding. The snapshot combines
durable caps with unexpired broker leases, masks both through a
monotonic ceiling, and lazily expires leases under `Process::cap_lock`.

`CapSetEmpty` denies every cap-gated effect (files, spawn, network,
debug, registry writes, serial output, microphone). It is not a full
seal: a capless process can still create windows, draw, exchange window
messages and play audio, because those syscalls carry no capability.

Denials log in one of two shapes. The central gate logs
`SyscallDispatch: capability gate denied` with the syscall number and the
pid; the shell command `caplog` shows the missing cap. Some handlers with
their own check, such as `SYS_WRITE`, print
`[sys] denied syscall=<NAME> pid=<P> cap=<NAME>`; others, such as
`SYS_FILE_WRITE`, only count the denial.

Three profiles:

- `CapSetTrusted` — every defined cap.
- `CapSetUserLaunch` — `kCapSerialConsole`, `kCapFsRead` and
  `kCapSpawnThread`. This is what a program started by the user runs with.
- `CapSetEmpty` — zero caps and a zero grant ceiling.

Spawn inherits durable authority
and the ceiling, never temporary lease bits. The three spawn syscalls
require exactly `kCapFsRead | kCapSpawnThread`.

See [Capabilities](Capabilities.md).

### 3. VFS namespace jail — `core::Process::root`

Every process has a `root` pointer into the ramfs tree. Path
resolution **always** starts here. No ambient global root. The VFS
walker and native / Win32 file calls take root-relative paths and
reject `..`. The Linux ABI keeps a per-process cwd and resolves
relative paths and `..` inside the process root before calling the
walker.

The VFS self-test (self-test builds) asserts that a sandbox root cannot
resolve `/etc/version`, `/bin` or a disk mount. A regression prints a
line such as `[fs/vfs-selftest] FAIL JAIL: sandbox cannot see /etc/version`
and halts the boot in a panic.

Files: `kernel/fs/{ramfs,vfs}.{h,cpp}`. See
[VFS](../filesystem/VFS.md).

### 4. W^X enforcement at the map-page choke points

`AddressSpaceMapUserPage` panics if flags include `kPageWritable`
without `kPageNoExecute`. `mm::MapPage` mirrors the same check for
kernel-half mappings. **No mapping API creates a writable-executable
page** — the canonical shellcode-injection substrate simply does not
exist. The one exception is inside the kernel: software breakpoints and
boot-time hot patches briefly make one `.text` page writable, only while a
single CPU is online.

`kPageGlobal` is also refused on user pages (a global mapping would
survive a CR3 flush -> cross-process TLB leak).

Files: `kernel/mm/address_space.cpp`, `kernel/mm/paging.cpp`. See
[W^X / NX Enforcement](WX-Enforcement.md).

### 5. Per-AS frame budget

`AddressSpace::frame_budget` caps how many 4 KiB user frames a
process can own. `AddressSpaceMapUserPage` refuses once the count hits
the budget.

| Started as | Budget |
|------------|--------|
| Sandbox profile (probes, manifest Sandbox profile) | 8 frames |
| Program started from Files or the Apps menu | 16384 frames (64 MiB) |
| Shell exec and trusted processes | 65534 frames (about 256 MiB) |

### 5b. Per-process CPU-tick budget

`Process::tick_budget` caps how many 100 Hz timer ticks a process's
tasks can be Running. The timer IRQ bumps `ticks_used` for the
currently-running task's process; when it exhausts the budget, the
process is marked dead. Ticks that a task spends waiting in the image
guard's prompt are not counted: that time is the user's. See
[Security Exceptions](Security-Exceptions.md).

## What This Composes Against

| Attack class | Defended by |
|--------------|-------------|
| Out-of-box read / write | Wall 1 (private AS) |
| Privilege escalation via syscall | Wall 2 (caps) |
| Path traversal / chroot escape | Wall 3 (per-process root + `..` ban) |
| Shellcode injection | Wall 4 (W^X) |
| Memory exhaustion DoS | Wall 5 (frame budget) |
| CPU exhaustion DoS | Wall 5b (tick budget) |

## What's Missing

- **Compositor isolation**: a sandbox process can post a window today.
  Co-process window-content read-back is gated by HWND ownership but
  not impossible-to-read by construction.
- **Audio**: playback carries no capability by design: a sandboxed process
  can play sound, and only its per-process mixer volume and mute limit it.
  Microphone capture needs `kCapAudioCapture`.
- **Side-channels**: KASLR only on the UEFI direct-loader path; KPTI
  switches on automatically on Meltdown-affected CPUs (`kpti=` to
  override). See [KPTI](KPTI.md).

## Related Pages

- [Capabilities](Capabilities.md)
- [W^X / NX Enforcement](WX-Enforcement.md)
- [Process Model](../kernel/Process-Model.md)
- [Subsystem Isolation](../kernel/Subsystem-Isolation.md)
- [VFS](../filesystem/VFS.md)
- [Attack Simulation](Attack-Simulation.md)
- [Runtime Recovery Strategy](Runtime-Recovery.md)
