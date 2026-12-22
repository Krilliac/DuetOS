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
`(durable | unexpired_leases) & ceiling`. Denials log
`[sys] denied syscall=<NAME> pid=<P> cap=<NAME>` and return `-1`.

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

## Two Profiles

- **`CapSetEmpty`** — zero bits. The sandbox profile. Only
  unprivileged syscalls (`SYS_GETPID`, `SYS_YIELD`, `SYS_EXIT`)
  succeed; everything observable from outside the process AS denies.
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

> **User-launched binaries get least privilege.** The Files app and the
> shell `peexec` command launch arbitrary user-chosen `.exe`/`.elf`
> files — these are **untrusted** and now spawn with `CapSetEmpty` plus
> only `kCapSerialConsole + kCapFsRead + kCapSpawnThread`, into the
> sandbox ramfs root with sandbox-class budgets (modelled on the browser
> broker's `DeriveChildCaps`). They no longer inherit `CapSetTrusted`.
> (Security audit SEC-008, CWE-250/269, 2026-06-07.)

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

- disable clears durable and leased live bits but preserves the ceiling;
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
| 1 | `kCapAudioCapture` |
| 2 | `kCapDebug` |
| 3 | `kCapDiag` |
| 4 | `kCapFsRead` |
| 5 | `kCapFsWrite` |
| 6 | `kCapInput` |
| 7 | `kCapJitCode` |
| 8 | `kCapNet` |
| 9 | `kCapNetAdmin` |
| 10 | `kCapPowerTune` |
| 11 | `kCapSchedPriority` |
| 12 | `kCapSerialConsole` |
| 13 | `kCapServiceControl` |
| 14 | `kCapSpawnThread` |
<!-- /AUTO:cap_list -->

_The capability inventory above is auto-synced by
`docs/sync-wiki.sh sync` from the `kCap*` enum in
`kernel/proc/process.h`._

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

- **`[sys] denied syscall=<NAME> pid=<P> cap=<NAME>`** — the process
  lacks the required bit. Either it was started with `CapSetEmpty` (or
  a profile missing that bit), or the syscall is gated on a cap the
  workload legitimately needs and the profile should grant it.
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
