# Frequently Asked Questions

> **Audience:** Newcomers, evaluators, the curious
>
> **Execution context:** N/A
>
> **Maturity:** Active

## Project Identity

### Is this a Linux distribution?

No. There is no Linux kernel anywhere in this tree. The kernel under
`kernel/` is written from scratch. Supported images reach it through GRUB's
Multiboot2 handoff on BIOS or UEFI firmware; the separate direct
`BOOTX64.EFI` loader hands off to `entry_uefi` but is experimental, not a
required CI gate and not shipped in the ISO.
Nothing else runs below it. `kernel/subsystems/linux/` is a
**guest ABI translator** — the same shape as `kernel/subsystems/win32/`,
a second entry ABI into our kernel so a Linux ELF binary can call
`syscall` and be served by DuetOS kernel APIs.

### Is this Wine?

No. Wine is useful prior art and is studied as a reference, but we do
not vendor it or link against it. The Win32 user-mode DLLs in
`userland/libs/` (counts: Project Statistics in [Home](../Home.md)) are
reimplementations.

### Is this ReactOS?

No. ReactOS is useful for understanding Win32 semantics; we do not fork
it. DuetOS is a from-scratch kernel with a direct PE-loader path into
ring 3.

### Is this a research microkernel?

No. Pragmatism over academic purity. The kernel is hybrid:
microkernel-style IPC shape, monolithic-style in-kernel drivers for hot
paths.

### What does "natively" mean for PE executables?

It means the PE binary's bytes — as shipped, MSVC-built, with all the
SEH / TLS / resource baggage of a real Windows executable — are mapped
into a fresh address space, relocated, IAT-patched against preloaded
DuetOS userland DLLs, and entered at its `AddressOfEntryPoint`. The
binary then makes Win32 calls into our DLLs which marshal to `int 0x80`
and trap into our kernel. No VM, no emulator, no host OS underneath.

## Build & Run

### Can I run/debug DuetOS on Windows?

Yes — there is a bespoke in-house VMM (`tools/vmm/`, native MSVC +
Windows Hypervisor Platform) that boots the unmodified kernel and
supports Visual Studio source-level kernel debugging, host-side
introspection, and record/replay. See
[In-House Windows VMM](../tooling/Windows-VMM.md).

### What compiler do I need?

Clang 18+, used as both the freestanding kernel compiler and the
host cross-compiler for the userland Windows PE toolchain.

### Why is the screen black after GRUB?

Almost always too little memory. QEMU gives a guest 128 MiB unless told
otherwise, and the kernel halts before it can draw anything. Add `-m 2G`
(512 MiB is the minimum) and, for a second CPU, `-smp 2`. In VirtualBox or
VMware set the machine's memory to 2 GB. If it stays black, start QEMU with
`-serial stdio`: the kernel says there why it stopped.

### Why isn't the build system building?

If you see "command not found" for `qemu-system-x86_64`, `grub-mkrescue`,
`xorriso`, `mtools`, or `ovmf` — those aren't pre-installed on the dev
host. Install them only when a task legitimately requires a live-boot
smoke test (see CLAUDE.md "Live-test runtime tooling — install on
demand"). Pure refactors and docs changes can stop at compile-clean.

### Can I run DuetOS on real hardware?

x86_64 + UEFI is the target. The build produces a hybrid ISO that
boots both SeaBIOS (legacy CSM) and UEFI (OVMF in QEMU; firmware on
real hardware). See [QEMU Smoke Tests](../tooling/QEMU-Smoke.md). Bare
metal validation cadence is informal — most live testing happens in
QEMU + OVMF.

### What about ARM64?

An AArch64 bring-up tier exists (`kernel/arch/aarch64`, presets
`aarch64-debug` and `aarch64-release`) and is built and booted on QEMU
`virt` in CI. Real ARM64 hardware is not supported yet.

## Architecture

### Why one kernel with two ABI faces?

Because shipping two parallel TCP stacks, two VFSes, two compositors,
two registries is how OSes rot. DuetOS has **one** of each, reachable
from two ABI front-ends (native + Win32). See
[Architecture Overview](Architecture-Overview.md) and
[Subsystem Isolation](../kernel/Subsystem-Isolation.md).

### How does a Win32 program reach the network?

`PE.text: call [__imp_send]` ->
`ws2_32!send` (translator DLL in `userland/libs/ws2_32/`) ->
`SYS_SOCKET_OP` marshal -> `int 0x80` ->
kernel syscall dispatch -> kernel net stack -> e1000 TX ring ->
packet on wire. Same kernel send backend that native sockets use.

### Where do Win32 privileges (SeDebugPrivilege, ACLs, integrity levels) actually gate?

They don't. Those Win32 surfaces are facades that satisfy probes — the
real authorization is the kernel's `kCap*` capability set on the
`Process` struct. See [Subsystem Isolation](../kernel/Subsystem-Isolation.md)
and [Capabilities](../security/Capabilities.md).

## Status

### What works today?

- Freestanding Win32 PEs (no CRT, direct `int 0x80`) — since Phase 1
- MSVC console PEs with CRT, threads, mutexes, events, atomics, printf,
  file I/O, registry queries — current
- `windows-kill.exe` (a real shipped third-party Windows binary) —
  end-to-end. It runs with `smoke=pe-winkill` or `pe-smokes=1`, and on
  bare metal; the default QEMU desktop boot skips it
- Windowed Win32 PEs (`windowed_hello`) — end-to-end. It starts by
  itself only on bare metal; under QEMU start it from the shell with
  `peexec /bin/windowed_hello.exe` (administrator only)
- Live Internet (DNS + TCP to a real Internet host) — current

### What still doesn't work?

- DCOM, cross-process apartments and OBJREF marshalling
- Real file pickers (`IFileOpenDialog::Show` returns `S_FALSE`)
- Direct3D geometry, hull, domain and compute shaders; D3D9 shaders,
  depth test and textures; GPU-executed rendering (D3D11/D3D12 vertex and pixel
  shaders run in a software VM)
- Common controls (ListView, TreeView, Toolbar, Rebar), selecting an
  outline font face, multi-threaded message queues
- Menus and scroll-bar calls in 32-bit programs
- Winsock: `getaddrinfo` returns IPv4 addresses only, and `WSAIoctl`
  always fails

Per-export status is in
[Win32 Surface Status](../reference/Win32-Surface-Status.md).

See [History > Phase 6](History.md#phase-6--windowed-win32--live-network)
for the latest status and what each missing track requires.

## Related Pages

- [Architecture Overview](Architecture-Overview.md)
- [History](History.md)
- [Project Pillars](Project-Pillars.md)
- [Win32 PE Subsystem](../subsystems/Win32-PE-Subsystem.md)
