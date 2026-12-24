# Getting Started with DuetOS

> **Audience:** Anyone new to the codebase
>
> **Execution context:** Host (Linux dev machine + QEMU)
>
> **Maturity:** Active

## Overview

DuetOS is a from-scratch x86_64 operating system that runs Windows PE
executables natively. This page walks you from a fresh clone to a booted
kernel printing on a serial console.

## Prerequisites

DuetOS targets a Linux dev host. The compiler/build baseline is:

- **Clang 18+** (used as both the freestanding kernel compiler and the
  cross-compiler for the userland Windows PE toolchain)
- **CMake 3.25+**
- **lld** (preferred kernel linker; `clang -fuse-ld=lld`)
- **GNU assembler** via clang for `.S` files (Intel syntax)
- **Ninja** (the presets use it)
- **Python 3.11+**
- **rustup**: `rust-toolchain.toml` pins `nightly-2026-01-15` with
  `rust-src` and the `x86_64-unknown-none` target; configure fails
  without `cargo`
- `lld-link` and `llvm-objcopy` on `PATH` without a version suffix, and
  `llvm-dlltool`
- **NASM 2.16+** is reserved for hand-written boot ASM if/when it lands; not
  required today

For the ISO build and live boot (install on demand — see CLAUDE.md
"Live-test runtime tooling — install on demand"):

```bash
sudo apt-get update
sudo apt-get install -y \
    qemu-system-x86 grub-common grub-pc-bin grub-efi-amd64-bin \
    xorriso mtools ovmf
```

Run `tools/dev/doctor.sh` before configuring.

## Build

```bash
# Configure (pick one)
cmake --preset x86_64-debug       # Kernel + userland, debug
cmake --preset x86_64-release     # Kernel + userland, release

# Build kernel + all userland DLLs + ISO
cmake --build build/x86_64-debug --parallel $(nproc)
```

Output:
- `build/x86_64-debug/kernel/duetos-kernel.elf`
- `build/x86_64-debug/duetos.iso`

`duetos.iso` is the supported release shape: on BIOS or UEFI firmware it
starts GRUB, which hands the kernel over through Multiboot2 (no kernel-image
KASLR slide on this path). The separate `boot/uefi/BOOTX64.EFI` target is an
experimental direct loader: it loads the kernel's PT_LOAD segments at a 2 MiB
KASLR slide, builds a versioned `DuetosBootInfo`, calls `ExitBootServices` and
jumps to `entry_uefi`, but it is not a required CI gate and neither the ISO nor
the installer ships it.

## Boot in QEMU

```bash
DUETOS_TIMEOUT=30 tools/qemu/run.sh build/x86_64-debug/duetos.iso
```

`run.sh` sets the guest's RAM. If you start QEMU yourself, pass `-m 2G -smp 2`:

```bash
qemu-system-x86_64 -m 2G -smp 2 -bios /usr/share/ovmf/OVMF.fd \
    -cdrom build/x86_64-release/duetos.iso -serial stdio
```

The minimum is 512 MiB. Measured on the release-lab ISO (UEFI, 2 CPUs,
2026-12-21): 256 MiB reaches the login screen, 224 MiB halts before the first
frame.

The default boot ends at the login screen of the Duet desktop. The
serial log reaches the `bringup-complete` metrics line and the login gate
message. A host without KVM can need much more than 30 s.

To see a third-party PE run, select its smoke profile (raise
`DUETOS_TIMEOUT` on a slow host):

```bash
DUETOS_SMOKE_PROFILE=pe-winkill tools/qemu/run.sh build/x86_64-debug/duetos.iso
```

It prints `Windows Kill 1.1.4 | Windows Kill Library 3.1.3`. That is a
real MSVC-built third-party Windows PE (`windows-kill.exe`) printing to
our serial console after going through our PE loader, our production
userland DLLs (counts in `wiki/Home.md`), our scheduler, and our
syscalls. The `[reg-fopen-test]` self-test lines appear only on bare
metal.

## Run the Hosted Tests

```bash
cmake -S tests/host -B build/host-tests -G Ninja -DCMAKE_C_COMPILER=clang-18 -DCMAKE_CXX_COMPILER=clang++-18
cmake --build build/host-tests && ctest --test-dir build/host-tests --output-on-failure
python3 tools/test/run-contract-tests.py
```

Hosted unit tests live under `tests/host/`, a standalone CMake project;
the preset tree (`build/x86_64-debug`) registers only the QEMU smokes.
The on-target self-tests run during the QEMU smoke boot. See
[Build System > Hosted Tests](../tooling/Build-System.md#hosted-tests).

## Reproduce the Screenshots

See [QEMU Smoke > Screenshot Capture](../tooling/QEMU-Smoke.md#screenshot-capture)
for the exact `screenshot-theme.sh` invocations used to capture each
screenshot in `docs/screenshots/`, including the `demo-windows=1` boot
flag that makes app windows visible to a headless capture.

## Next Steps

- **New to the codebase**: read [Architecture Overview](Architecture-Overview.md)
  then [Project Pillars](Project-Pillars.md), then [History](History.md) for
  how the system arrived at its current shape.
- **Working on the kernel**: [Boot Path](../kernel/Boot.md), then
  [Memory Management](../kernel/Memory-Management.md) and
  [Subsystem Isolation](../kernel/Subsystem-Isolation.md).
- **Working on the Win32 surface**: [Win32 PE Subsystem](../subsystems/Win32-PE-Subsystem.md)
  and [PE Loader](../subsystems/PE-Loader.md).
- **Contributing**: [Coding Standards](../tooling/Coding-Standards.md) and
  [Contributing](../advanced/Contributing.md).

## Related Pages

- [Architecture Overview](Architecture-Overview.md)
- [Build System](../tooling/Build-System.md)
- [QEMU Smoke Tests](../tooling/QEMU-Smoke.md)
- [Troubleshooting](../advanced/Troubleshooting.md)
