# Running Third-Party Software

> **Audience:** Mixed -- users trying a program, contributors choosing the next runtime gap
>
> **Execution context:** Both (kernel loaders + userland DLLs / guest libc)
>
> **Maturity:** active -- static Linux ELFs and MSVC PEs run; dynamic Linux, C++ runtime, installers, .NET and GPU compute are planned

## Overview

DuetOS runs foreign binaries through two **facades** over one kernel. Neither
subsystem drives the OS; both translate an ABI and issue cap-gated native
syscalls ([Subsystem Isolation](../kernel/Subsystem-Isolation.md)). This page
says what works today, how to try it, and what each larger runtime (Python,
compilers, .NET, GPU compute) still needs. The work items live in the
[Roadmap](../reference/Roadmap.md#third-party-runtimes--approved-plan-2026-12-12).

## When to Read

Read this before porting a program or when asking "will X run?".

## Windows PE (Win32 subsystem)

- The PE is mapped, relocated, and its IAT bound to preloaded DuetOS userland
  DLLs under `userland/libs/`; `int 0x80` enters the kernel
  ([Win32 PE Subsystem](../subsystems/Win32-PE-Subsystem.md),
  [PE Loader](../subsystems/PE-Loader.md)).
- A real 80 KB MSVC binary (`windows-kill.exe`, 100 imports across 12 DLLs, SEH + TLS) runs with
  `smoke=pe-winkill` or `pe-smokes=1`, and on bare metal; the default
  QEMU desktop boot skips it. An import the loader cannot resolve is bound to a miss-logger
  that names the function when called (`[win32-miss]`), so a failing app tells
  you which export to add.
- Per-export status (REAL / STUB / MISSING) is in
  [Win32 Surface Status](../reference/Win32-Surface-Status.md).
- Test hook: the `peexec=<FATPATH>` kernel command-line option runs a PE from
  the FAT volume at boot (`kernel/core/boot_bringup.cpp`). It runs only in a
  Debug-flavour kernel built with the runners (`DUETOS_BOOT_RUNNERS`, on by
  default in the `x86_64-debug` presets every harness uses, off in the debug
  ISOs `release.yml` publishes), under
  an emulator, on a boot with no `smoke=` profile (`kernel/core/boot_exec_gate.h`;
  a Release kernel, in a VM or not, and bare metal print `[peexec] refused`),
  and the image gets the user-launch
  capability set in the sandbox namespace, like the `PEEXEC` shell command: no
  file writes, no network, no debug caps.

What PE programs need beyond today:

| Need | Gap | Roadmap item |
|------|-----|--------------|
| C++ programs using exceptions, locale, iostreams | `msvcp140` is now real for throw helpers, C threads, `exception_ptr` and narrow iostreams; locale facets are still stubs (see [Win32 Surface Status](../reference/Win32-Surface-Status.md)) | Real `msvcp140` |
| Installers (`.msi`) | `msi.dll` / `msiexec` install simple per-user packages only ([Windows Installer](../subsystems/Windows-Installer.md)); a `peexec` / Files launch holds no file-write capability, so it cannot install | Installer launch rights |
| Registry-heavy apps | registry limited to 512 values (128 per process tree, 256 bytes each) and 64 created keys (16 per owner) ([Win32 Registry](../subsystems/Win32-Registry.md)) | Registry growth |
| .NET / managed executables | Needs a hosted CLR; deferred | .NET through the Win32 path |
| D3D / GPU apps | Rendering is CPU-side | GPU compute (Roadmap) |

## Linux ELF (Linux subsystem)

- `SpawnElfLinux` loads the ELF; Linux syscalls are served by the Linux
  dispatcher over DuetOS kernel APIs (~360 handled,
  [Linux ABI](../subsystems/Linux-ABI.md)). Static binaries are the
  validated default. The self-tests (`synfull` and friends) run with
  `smoke=linux` or on bare metal with no smoke profile; a default QEMU
  boot starts none of them.
- Dynamic binaries: the kernel honours `PT_INTERP` and maps the interpreter,
  searching the exact path and then fixed fallbacks
  (`/lib64/ld-musl-x86_64.so.1`, `/usr/lib/ld-musl-x86_64.so.1`, four glibc
  `ld-linux-x86-64.so.2` locations) listed in
  `kernel/proc/linux_interp_fallback.h`. **No
  loader, libc or `/usr` tree ships in the OS image**; a missing
  interpreter fails the spawn.
- To try any ELF (static or dynamic), use `tools/test/run-elf.sh <host-elf>`:
  it stages the binary, the interpreter and the `ldd` closure onto the FAT32
  image at their exact guest paths and boots QEMU with `elfexec=`. Like
  `peexec=`, `elfexec=` runs only in a Debug kernel built with the runners, under an emulator with no
  `smoke=` profile and spawns with the user-launch capability set (no `kCapFsWrite`); it keeps
  the boot namespace so the loader and libraries on `/disk/0` resolve.
- File routing: opens are process-root aware and dispatch across the visible
  mounts via `fs::VfsMapPathForProcess` (`kernel/subsystems/linux/syscall_file.cpp`);
  FAT32 volume 0 is only the last fallback. What is missing is an image-built
  `/usr` volume and its mount-table entry.

What Linux programs need beyond today:

| Program | Needs | Roadmap item |
|---------|-------|--------------|
| Dynamic C programs, CPython | Shipped musl loader + libc, `/usr` layout and mount entry | Linux dynamic runtime |
| gcc / clang, make | The above plus fork/exec/pipe/mmap endurance | Native compilers on DuetOS |
| PyTorch | Python plus a real GPU compute path (Vulkan backend) | GPU compute |
| CUDA software | Not possible: needs NVIDIA's proprietary kernel driver | Out of scope |

## Capability surface

Both facades obey the same gates: writes need `kCapFsWrite`, console output
`kCapSerialConsole`, thread creation `kCapSpawnThread`. A third-party binary
never gets more than a native process with the same caps
([Capabilities](../security/Capabilities.md)).

## Related Pages

- [Roadmap](../reference/Roadmap.md) -- the ordered plan
- [Win32 PE Subsystem](../subsystems/Win32-PE-Subsystem.md)
- [Linux ABI](../subsystems/Linux-ABI.md)
- [Image Loaders](../kernel/Loader.md)
