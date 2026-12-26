# Capabilities

> **Audience:** Kernel hackers, security folks, syscall-handler authors
>
> **Execution context:** Kernel — `cap_gate` runs before every privileged syscall
>
> **Maturity:** v0 stable

## Overview

DuetOS uses a capability-bit model for privilege gating. Every process
holds durable caps, generation-tagged temporary leases, and a monotonic
grant ceiling. Every privileged syscall checks an effective snapshot:
`(durable | unexpired_leases) & ceiling`.

A denial by the central gate logs `SyscallDispatch: capability gate denied`
with the syscall number and the pid, and returns `-EACCES`; the shell
command `caplog` (admin line) shows the missing cap. Handlers with their own check
return their own failure value (`SYS_WRITE` returns `-EACCES`,
`SYS_FILE_OPEN` `-1`, `SYS_PROCESS_OPEN` 0). Some of them, such as these
three, print `[sys] denied syscall=<NAME> pid=<P> cap=<NAME>`; others,
such as `SYS_FILE_WRITE`, only count the denial.

There is no setuid. Capability state is the only privilege model, and
the elevation broker is the only controlled post-spawn grant bridge.

## Files

- `kernel/proc/process.h` — the `kCap*` enum. **This is the single
  source of truth for the bit values**; `docs/sync-wiki.sh sync`
  regenerates the inventory below from it
- `kernel/syscall/cap_table.def` — the `X(SYS_NAME, REQUIRED_MASK)`
  syscall-to-cap rows. It maps syscalls onto bits; it does not define
  them (there is no `CAP_BIT` macro)
- `kernel/syscall/cap_gate.{h,cpp}` — syscall-to-mask table lookup,
  effective snapshot check, and denial log path
- `kernel/proc/process.{h,cpp}` — the `kCap*` enum, `CapSet`, the
  ceiling/lease state, and the only public capability mutation helpers
- `kernel/security/{broker,grace}.{h,cpp}` — role/password policy,
  positive-duration Process leases, and prompt-suppression metadata
- `tools/test/capability-access-static.py` — rejects direct published
  `Process` capability access and drift in the exact spawn masks

> A **separate, unrelated** `enum class Cap` lives at
> `kernel/security/privilege/scope.h:33-41` (5 members: `FsRead`,
> `FsWrite`, `ProcSpawn`, `KernelRead`, `Net`). It belongs to the
> privileged-origin / `duetos::security::privilege` path and is a
> distinct namespace from `core::Cap` (`kCap*`). The kernel cap gate
> uses `kCap*`, not this enum — don't conflate the two.

## Three Profiles

- **`CapSetEmpty`** — zero bits. The sandbox profile. It denies every
  cap-gated effect (files, spawn, network, debug, registry writes, serial
  output, microphone). It is not a full seal: a capless process can still
  create windows, draw, exchange window messages and play audio, because
  those syscalls carry no capability.
- **`CapSetUserLaunch`** — `kCapSerialConsole`, `kCapFsRead` and
  `kCapSpawnThread`. This is what a program started by the user runs with:
  it can read files its root exposes and start threads, but has no file
  writes, network, input snooping, debug or diagnostics.
- **`CapSetTrusted`** — every defined cap. For kernel-shipped userland
  fixtures and trusted system processes **only** — never for an
  operator-chosen binary (it includes `kCapDebug` = cross-process VM
  read/write + `SetContext`, and `kCapDiag` = `SYS_DIAG_FAULT_INJECT`, a
  guest-reachable kernel panic).

A real process between these extremes uses `CapSetEmpty` plus
selectively-granted bits. Caps are ABI: numbers never change.

> **`kCapDebug` is not a total cap.** Cross-process debug access
> (`SYS_PROCESS_OPEN`/`VM_*`/`SECTION_*`/`THREAD_*`, cross-process APCs,
> Linux `pidfd_getfd` and cross-process signals) also requires
> `core::ProcessMayDebug`: the target's effective caps and its ceiling
> must each be a subset of the caller's, so a developer-role debugger
> cannot write into a `CapSetTrusted` process and inherit its authority.
> The rule is re-checked at every use, because caps change after a
> handle is opened.

> **User-launched binaries get least privilege.** The Files app, the Apps
> menu, the shell `peexec` command and a boot-time `peexec` launch
> arbitrary user-chosen `.exe`/`.elf` files — these are **untrusted** and
> spawn with `CapSetUserLaunch` as caps and as grant ceiling, into the
> sandbox ramfs root. Linux ELFs started from the shell also get
> `kCapFsWrite` (`ShellPeerLaunchCaps`). None of them inherits
> `CapSetTrusted`. The frame budgets are larger than the sandbox profile's;
> see [Sandboxing](Sandboxing.md). (Security audit SEC-008, CWE-250/269.)

## Why `kCapNone = 0` is a Sentinel

The bit-0 slot is reserved as the "no capability" sentinel — it is
not a real cap. Real caps start at bit 1. `CapSetHas(s, kCapNone)` is
always false, so initialised-to-zero structs default to "no
privilege" rather than "has cap zero."

## Sentinel `kCapCount`

Last enum entry, not a live cap. `CapSetTrusted` loops
`[1 .. kCapCount)` to build the full set.

## Cap Numbering is ABI

A process image with a "requested caps" manifest stored on disk would
break if we renumbered bits. Always **add at the end** of the `kCap*`
enum in `kernel/proc/process.h`, immediately before `kCapCount`; never
reuse a retired number.

Adding one is not free — walk this list:

- Add a `CapName()` arm and a matching `Expect` in `ProcessSelfTest`
  (`kernel/proc/process.cpp`), or the boot self-test's
  "every enumerator has a name" loop panics.
- Check anything sized by `kCapCount`. `RolePolicy::grace_seconds`
  grows, which grew the RBAC snapshot's role record past its envelope
  when `kCapPowerTune` landed — see `kRoleRecordBytes` and the format
  version beside it in `kernel/security/rbac.cpp`.
- Decide whether the new bit belongs in the SEC-008 least-privilege
  spawn set. `CapSetTrusted` picks it up automatically from the
  `[1 .. kCapCount)` loop; the untrusted sets enumerate explicitly and
  will silently withhold it, which is the safe default.
- Re-run `docs/sync-wiki.sh sync` for the inventory below.

## Syscall <-> Cap Mapping

`kernel/syscall/cap_table.def` ties each syscall to the bit it
checks. The dispatcher consults this table during dispatch (or via
generated case statements per build choice). See
[Syscalls](../kernel/Syscalls.md).

### Handler-enforced caps: microphone capture, Linux tty output

Some cap checks are argument- or call-pattern-dependent, so their
syscalls stay **dynamic** rows in `abi/native_syscalls.json` (no
`cap_table.def` row) and the handler enforces the cap:

- **Microphone capture -> `kCapAudioCapture`.** `SYS_AUDIO_READ` and the
  capture ops (4..7, 9) of `SYS_AUDIO_DEVICE_INFO`
  (`kernel/syscall/audio_syscall.cpp`, `CallerMayCaptureAudio`) require
  the dedicated `kCapAudioCapture` bit (14), split out of `kCapInput` so
  callers that poll global keys/cursor cannot also record from the mic.
  The check runs before `CaptureStart`, so a capless caller never
  switches the microphone on or drains the capture ring. A capless
  caller sees a consistent "no capture device" (device info reports 0,
  reads return 0 frames). The refusal is **not** counted toward the
  100-denial sandbox kill threshold: capture APIs poll, and a counted
  denial per poll killed ordinary capless apps within seconds. That is
  also why the row is not a static `SyscallGate` row (the gate counts
  every refusal). An authorized caller reads the shared capture ring
  through its own per-process cursor
  (`kernel/subsystems/audio/audio_capture_readers.h`), so one recorder
  cannot drain another; the cursor is released, and the microphone
  stopped with the last recorder, at process exit. Playback is ungated
  by design: each process mixes only through its own producer cursors and
  the per-process mixer volume / mute can silence it. No built-in role
  except `root` holds `kCapAudioCapture` (`developer`/`auditor` do not).
- **Linux tty / COM1 output -> `kCapSerialConsole`.** Linux writes that
  reach COM1 (fd 1/2 on the reserved tty, `sendfile` to such an fd, and
  `open("/dev/tty")` + `write`) share one gate,
  `LinuxTtySerialWriteAllowed` (`kernel/subsystems/linux/linux_tty_gate.h`),
  the same cap native `SYS_WRITE` to fd 1 needs. A denial returns
  `-EACCES` and is counted. A redirected fd 1/2 (pipe, file) follows its
  real target and is not gated. See
  [Linux ABI](../subsystems/Linux-ABI.md).
- **Message box trace -> `kCapSerialConsole`.** `SYS_WIN_MSGBOX` writes its
  `[msgbox]` console line only for a holder. Without the cap the call still
  returns IDOK and counts no denial, because the box itself is drawn by
  `user32`.
- **Win32 diagnostic dumps -> `kCapSerialConsole`.** The five dump
  operations of `SYS_WIN32_CUSTOM` (flight, handles, quarantine,
  contention, input replay) write many raw serial lines at the program's
  request; without the cap they return -1, write nothing and count a
  denial. `SetPolicy` logs at debug level instead of raw serial. The graph
  that the deadlock detector prints needs the cap as well; without it the
  program still learns of the deadlock and one debug line is logged. The dump
  at process exit is the kernel's own and is not gated.
- **System locale -> `kCapFsWrite`.** `NtSetDefaultLocale` and
  `NtSetDefaultUILanguage` change one value for every process, so they
  need what a registry write needs; a denial is
  `STATUS_ACCESS_DENIED` and is counted.
- **Linux socket fd data -> `kCapNet`.** The dispatcher gates every
  socket-family syscall number on `kCapNet`; `read` / `write` on a socket
  fd (and `readv` / `writev` / io_uring `READ` / `WRITE`, which run
  through the same `DoRead` / `DoWrite` arms) check it too
  (`LinuxSocketFdIoAllowed`, `syscall_io.cpp`), matching native
  `SYS_SOCKET_OP`, whose send and recv ops are gated. A socket fd carries
  no authority of its own: one created while the cap was held (a lease
  that has since expired) or received over `SCM_RIGHTS` moves no data
  without the live cap. A denial returns `-EACCES` and is counted.
- **Linux readlink / chdir -> `kCapFsRead`.** `readlink` / `readlinkat`
  of a real filesystem symlink needs `kCapFsRead`, as `open`, `stat` and
  native `SYS_FILE_READLINK` do; the process's own virtual links
  (`/proc/self`, `/proc/self/exe`, `/proc/self/fd/N`, `/dev/std*`) stay
  readable. The cap gates reading a link, not asking whether a path is
  one: a path that is not a symlink (a regular file, a directory,
  `/dev/null`, a `/proc` pseudo file) is `-EINVAL` whatever the caller's
  caps, so glibc `realpath` works for a capless process. Without the cap,
  `-EACCES` (counted) means "this is a RamVol / DuetFS symlink", and a
  missing path is also `-EINVAL`: `-ENOENT` reaches only a caller that
  could `stat` the path, so readlink tells a capless caller nothing about
  which non-links exist. One exception, which is a wall rather than a cap
  gate: the kernel-private RamVol file `/run/guard-allowed` is `-EACCES`
  (uncounted) for every caller, with or without the cap, before any probe,
  so the answer does not depend on whether it exists or what it is.
  Known gap: only RamVol and DuetFS links are read; an ext4 symlink
  answers `-EINVAL` (`// GAP:` in `LinuxResolveReadlink`). `chdir` stats
  its target through the same gate, so it is not an existence oracle
  `stat` would refuse; `chdir("/")` needs no cap.

### A cap with no syscall: `kCapPowerTune`

`kCapPowerTune` (added 2026-07-29) has **no row in `cap_table.def`, on
purpose.** It gates writing the CPU P-state MSRs
(`IA32_PERF_CTL` / `IA32_HWP_REQUEST` / `MSR_PSTATE_CTL`) via the shell's
`cpufreq set`, and there is deliberately no syscall that reaches that
path — so no Win32 or Linux thunk can drive the clock regardless of what
caps the guest holds. Driving frequency is both a thermal hazard and a
side-channel lever (Hertzbleed), so the containment here is the
*absence of a path*, not a check on one.

Two consequences worth knowing before extending it:

- The cap check lives at the caller (`RequireCap` in the shell), not in
  `arch::CpuFreqSetTarget` — `arch` has no view of the process model.
  Any new caller must take the cap itself.
- It is additionally gated on a `cpufreq=tune` boot cmdline, so holding
  the cap on a default boot still writes nothing. See
  [Power-Management](../drivers/Power-Management.md) and
  [Hardware-Safety](Hardware-Safety.md).

## Win32 / NT Privilege Surface

Win32 has its own privilege model — `NtAdjustPrivilegesToken`,
`SeDebugPrivilege`, integrity levels, ACLs. Per
[Subsystem Isolation rule 2](../kernel/Subsystem-Isolation.md), token
adjustment is a real translation into the kernel capability model:

- disable of SeDebug / SeIncreaseBasePriority clears durable and leased
  live bits but preserves the ceiling;
- SeBackup and SeRestore are flags of their own (`Process::win32_privileges_off`):
  off and on again leave `kCapFsRead` / `kCapFsWrite` alone and never prompt.
  "On" succeeds only while the process holds the file capability;
- `SE_PRIVILEGE_REMOVED` clears the bit and permanently lowers the
  process ceiling;
- enable of a missing mapped privilege routes through the broker and
  can install only a positive-duration lease;
- integrity levels and ACL-shaped probes remain facades.

Current mapped LUIDs are Debug → `kCapDebug`, Backup →
`kCapFsRead`, Restore → `kCapFsWrite`, and IncreaseBasePriority →
`kCapSchedPriority`. The next privileged kernel operation still
performs the authoritative cap check.

<!-- AUTO:cap_list -->
| # | Capability |
|---|------------|
| 1 | `kCapSerialConsole` |
| 2 | `kCapFsRead` |
| 3 | `kCapDebug` |
| 4 | `kCapFsWrite` |
| 5 | `kCapSpawnThread` |
| 6 | `kCapNet` |
| 7 | `kCapInput` |
| 8 | `kCapNetAdmin` |
| 9 | `kCapDiag` |
| 10 | `kCapSchedPriority` |
| 11 | `kCapPowerTune` |
| 12 | `kCapServiceControl` |
| 13 | `kCapJitCode` |
| 14 | `kCapAudioCapture` |
<!-- /AUTO:cap_list -->

_The capability inventory above is auto-synced by
`docs/sync-wiki.sh sync` from the `kCap*` enum in
`kernel/proc/process.h`. `#` is the enum value, which is the cap's bit
number._

## Threading and Locking

`Process::cap_lock` serializes durable caps, lease
generation/deadline state, and the monotonic ceiling. All published
reads use `ProcessCapsSnapshot` or `ProcessHasCap`; the snapshot lazily
expires overdue leases under the same lock. The grace cache may be
evicted or reaped independently because its rows are metadata only.
Lock order is grace-cache lock → `Process::cap_lock`; Process helpers
never call back into the cache or scheduler.

## Performance

The gate takes one per-process spinlock, expires only lease bits that
are present, computes one bitmask snapshot, and releases the lock
before dispatch. It performs no allocation, scheduler-wide lookup, or
grace-cache walk. Processes without live leases take the short expiry
path.

## Troubleshooting

- **`SyscallDispatch: capability gate denied` (with `num` and `pid`), or
  `[sys] denied syscall=<NAME> pid=<P> cap=<NAME>`** — the process
  lacks the required bit. The first line comes from the central gate and
  does not name the cap; `caplog` does. The second comes from handlers
  with their own check, such as `SYS_WRITE`. Either the process was
  started with `CapSetEmpty` (or a profile missing that bit), or the
  syscall is gated on a cap the workload legitimately needs and the
  profile should grant it.
- **A Win32 PE got success from `NtAdjustPrivilegesToken` but still
  can't do the thing.** The privilege may be unmapped, its broker
  request may have returned `STATUS_NOT_ALL_ASSIGNED`, its lease may
  have expired, or the bit may have been permanently removed from the
  ceiling. The kernel effective snapshot is authoritative.
- **Elevation never succeeds on a clockless boot.** Intentional
  fail-closed behavior: without a monotonic time source the kernel
  cannot enforce a lease deadline.

## Related Pages

- [Sandboxing](Sandboxing.md)
- [Subsystem Isolation](../kernel/Subsystem-Isolation.md)
- [Process Model](../kernel/Process-Model.md)
- [Syscalls](../kernel/Syscalls.md)
