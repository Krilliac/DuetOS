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
pid; the shell command `caplog` (admin line) shows the missing cap. Some handlers with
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

#### Path grants: what a launched app sees of the disk

A program the user starts (Files, the Start menu, `peexec`) runs with
`CapSetUserLaunch()` in the sandbox root, which shows it no disk. The
launchers go through `kernel/proc/user_launch.{h,cpp}`, which opens two
FAT32 folders to it (`kernel/proc/path_grants.h`, `Process::path_grants`):

| Folder | Access |
|--------|--------|
| The folder the program was started from | read; for `/APPS` itself only its listing and the files directly in it, never the inside of another program's folder |
| `/APPDATA/<32 hex>` on volume 0, made on first launch | read and write |

- The hex name is SHA-256 over the account name and the program's path, so
  another program or another account gets another folder. Without a signed-in
  account (or for a program on another volume) there is no data folder. The
  shell uses the account that owns the command line, never the desktop user
  for a serial or remote line.
- Never granted as an app folder: the volume root, `/APPDATA`, the desktop
  apps' own stores (`NOTES`, `CALENDAR`, `BOOKMARK`, `TRASH`), system folders,
  and shared piles such as `DOWNLOAD`, `/unzip`, `Documents` or a whole home folder. A
  program started from there still gets its data folder.
- `X:\Users\<any>\AppData\{Roaming,Local,LocalLow}\...`, the profile paths
  the Win32 DLLs report, stand for the same folders inside the data folder.
- Grants are set while the process is private and never change. A child in the
  same namespace gets a copy of its parent's; nothing can add to a table.
- A grant names a mount incarnation: after a remount it matches nothing.
  The launcher passes the mount it found the program on, and when another
  volume is in the slot by then, nothing is granted and no data folder is
  made on it (the spawn refuses such a launch anyway).
- FAT32 has no links, so a path below a granted folder cannot lead out of it.
- The data folder ends with its account's turn at the desktop. A program that
  was started survives a logout and its window is still there for the next
  user. When a Local session opens for another account than the last Local one
  (at the gate, or `su` / `login` in the desktop Terminal), `AuthLoginOn`
  (`security/auth.cpp`) advances an epoch under the auth lock. Every grant table
  recorded the epoch at launch, and from then on an older table opens, lists,
  creates and changes nothing in a data folder, also not through a handle that
  is already open for writing, and not when the first account comes back. One
  write that was past the check at that moment may still finish. The same
  account returning after a lock or a logout keeps its folders, and a `login` on
  COM1 or drsh ends nobody's. The launchers (`DesktopUserLaunchInit`,
  `ShellUserLaunchInit`) read the epoch before the account's name, so a sign-in
  in between can only give a grant that is already over. The program is not
  ended and gets ordinary errors, not sandbox denials, which would kill it. Host
  tests: `test_app_path_grants` (`app_path_grants_sessions.h`),
  `test_auth_gui_logout_gl` (`auth_desktop_account_cases.h`).

A write grant replaces `kCapFsWrite` for create, rename, mkdir, unlink, write
and truncate, and only inside the data folder: `VfsMapPathForProcess` reports
every other target as read-only to such a process, and a file handle carries a
mark (`kPathGrantWriteRow`) without which it cannot be written through.
Programs started any other way (`SYS_SPAWN` from a trusted process, services,
boot runners) have no grants and see what they saw before.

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

- **Programs outlive their user**: nothing ends a launched program at logout or
  user switch. It loses the data folder (above) but keeps running, keeps its
  window on the next user's desktop, can still read its own folder, and can
  read on through a data file that it had open. See the Roadmap, "Programs of
  the user before".
- **App data is private from other apps, not from users**: FAT32 has no
  owners, so anyone at the desktop can open `/APPDATA` in Files. A program
  replaced at the same path inherits the data folder of the old one.
- **App data has no size limit by default**: a launched app can fill the
  system volume through its data folder. Its creates, writes and truncates
  are charged to the [disk quota](../filesystem/VFS.md#disk-quotas) of uid
  65534, so an administrator can cap them (`quota on /disk/0`, `quota set
  /disk/0 65534 ...`), but only all launched apps of all accounts together.
- **Launched apps**: setting attributes or times, the Linux file syscalls'
  writes, and `CreateProcess` on a program in the granted folder still fail
  for an app that only holds grants (the Win32 spawn call resolves by the
  root alone). So does saving to the temp path: `GetTempPathA/W` return
  `X:\`, the volume root, which is never granted. The native `SYS_SPAWN`
  does resolve through the grants: an ELF in a granted folder starts, with
  the caller's caps and grants and never more.
- **`linuxexec`** starts its ELF in the sandbox root with `kCapFsWrite` and
  without grants, so the program reads none of the files beside it; grants
  are only for processes without that cap (`ProcessSetPathGrantsBeforePublish`).
- **Change notifications** on a granted folder never fire: the watch keeps
  the path as the program spelled it (`/disk/0/...`) and events are recorded
  relative to the volume.
- **Removing a folder**: `DeleteFile` refuses one and `RemoveDirectoryA/W` are
  stubs that fail, so an app can empty a folder in its data folder but not
  remove it.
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
