# DuetOS

[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/krilliac/duetos)

**A from-scratch operating system that boots on real PC hardware and runs Windows `.exe` files natively** — not under a VM, not through Wine, not as an emulator on top of Linux. The PE loader, the NT syscall layer, and the reimplemented Win32 DLLs (`kernel32`, `ntdll`, `user32`, `gdi32`, `ucrtbase`, `msvcp140`, `d3d11`, …) live in this repo as a peer ABI alongside the native one.

![DuetOS desktop, Duet theme — Calculator, Notepad, Files, Task Manager, Kernel Log, Clock, GFX Demo, island taskbar](docs/screenshots/06-desktop-duet.png)

Everything in that screenshot is painted in a single compose pass by our kernel-side compositor:

- **Calculator, Notepad, Files, Task Manager, Kernel Log, Clock** — native DuetOS apps.
- **GFX Demo** (top right) — a native app computing every pixel in its client area on every frame; the same `FramebufferPutPixel` / `FramebufferFillRect` primitive set our `d3d11` / `d3d12` / `dxgi` DLLs call into when a Windows PE goes `D3D11CreateDeviceAndSwapChain → ClearRenderTargetView → Present`.
- **Window chrome** — the "Aurora" glass look: rounded bodies, an Aero-lineage specular ramp on each title bar that terminates hard at the midpoint, and a sheen hairline on the top edge. Design bundle: [`docs/aurora-theme/`](docs/aurora-theme/).
- **Taskbar** — a centred, inset, rounded island carrying the Start button, pinned apps, tray, and clock, with the desktop showing on every side. `Ctrl+Alt+Y` hot-swaps to Classic / Slate10 / Amber, which keep their flat, full-width, square chrome. `theme=<name>` on the kernel cmdline picks one at boot.

---

## Running real Windows binaries

```
[reg-fopen-test] ProductName="DuetOS" (type=1, size=7)
[reg-fopen-test] /bin/hello.exe first two bytes: 0x4d 0x5a
[reg-fopen-test] all checks passed
Windows Kill 1.1.4 | Windows Kill Library 3.1.3
Not enough argument. Use -h for help.
[I] sys : exit rc val=0x1234
```

The default QEMU desktop boot does not print this. It ends at the login screen. Run `DUETOS_SMOKE_PROFILE=pe-winkill tools/qemu/run.sh build/x86_64-debug/duetos.iso` (raise `DUETOS_TIMEOUT`) to see the "Windows Kill" line. The `[reg-fopen-test]` lines appear only on bare metal.

The "Windows Kill" line is **not ours**. It's `windows-kill.exe` — a third-party 80 KB MSVC-built PE with **100 imports across 12 DLLs**, downloaded as-shipped from its release page. Our PE loader maps it, our import resolver binds every call against the preloaded DLLs' export tables, and the program runs to a clean exit through our `kernel32` / `advapi32` / `dbghelp` / `msvcp140` / `vcruntime140` / `ucrtbase` surface. No source patches, no relinking, no recompile.

Windows binaries that open windows work too. `/bin/windowed_hello.exe` imports `CreateWindowExA`, `ShowWindow`, and `MessageBoxA` from our `user32.dll`, then issues `int 0x80` with `SYS_WIN_CREATE` (58) / `SYS_WIN_SHOW` (60) / `SYS_WIN_MSGBOX` (61); the kernel handlers land a real window in the compositor next to Calculator and Notepad. It starts by itself only on bare metal; under QEMU start it from the shell with `peexec /bin/windowed_hello.exe` (administrator only). See [`docs/screenshots/07-windowed-hello.png`](docs/screenshots/07-windowed-hello.png).

---

## How it fits together

```
Windows PE applications
        ↓ imports
Win32 translator DLLs  (userland/libs/; live counts in wiki/Home.md Project Statistics)
        ↓ int 0x80
DuetOS kernel  (one VFS, one TCP stack, one compositor, one registry)
        ↓
Kernel-mode drivers  (PCIe, NVMe, AHCI, xHCI/USB, e1000, HDA, GPU)
```

The Win32 DLLs are **translators**, not a parallel subsystem. A native DuetOS app and a Windows PE both make the same syscalls to the same kernel, walk the same address-space tables, and paint into the same compositor. There is no second TCP stack, no shadow VFS, no parallel registry. Subsystem isolation rules and the audit checklist live in [`wiki/kernel/Subsystem-Isolation.md`](wiki/kernel/Subsystem-Isolation.md).

Kernel: x86_64 boot through GRUB + Multiboot2 on BIOS or UEFI firmware, 4-level paging, SMP-aware scheduler, W^X + SMEP/SMAP + ASLR + stack canaries + retpoline, capability-based IPC, numbered syscalls (count: wiki/Home.md Project Statistics). PCIe enumeration, NVMe, AHCI, xHCI/USB, PS/2, Intel HDA, e1000 NIC. HPET-calibrated LAPIC timer. Kernel-mode breakpoint subsystem with hardware DR gates. Live crash dump with inline symbol resolution.

No Linux kernel under this tree, no GNU userland, no Wine vendoring, no ReactOS fork. The kernel is written from scratch. Supported release images boot through GRUB's Multiboot2 handoff on either BIOS or UEFI firmware. The in-tree direct `BOOTX64.EFI` loader is experimental: it loads the kernel's PT_LOAD segments at a 2 MiB-aligned KASLR slide, builds a versioned `BootInfo` and hands off after `ExitBootServices`, but it is not a required CI gate and the release ISO does not use it, so the shipped kernel boots unslid.

---

## Try it

**Pre-built ISO** — boot in QEMU in 30 seconds, no toolchain needed:

```bash
wget https://github.com/krilliac/duetos/releases/download/latest-release/duetos-release.iso
qemu-system-x86_64 -m 2G -smp 2 -bios /usr/share/ovmf/OVMF.fd -cdrom duetos-release.iso -serial stdio
```

Keep the `-m`: QEMU gives a guest 128 MiB by default, and DuetOS then stops on
a black screen after GRUB. It needs at least 512 MiB; 2 GiB is comfortable.

Here OVMF supplies UEFI **firmware**; the hybrid ISO still runs GRUB, which
hands the kernel over through Multiboot2. This is not the experimental direct
`BOOTX64.EFI` path.

**From source** — clone, configure, build, boot:

```bash
git clone https://github.com/krilliac/duetos.git && cd duetos
cmake --preset x86_64-debug
cmake --build build/x86_64-debug --parallel $(nproc)
DUETOS_TIMEOUT=30 tools/qemu/run.sh build/x86_64-debug/duetos.iso
```

Toolchain: Clang 18+, lld, CMake 3.25+, Ninja, Python 3.11+ and rustup (`rust-toolchain.toml` pins `nightly-2026-01-15` with `rust-src` and `x86_64-unknown-none`); `lld-link` and `llvm-objcopy` on `PATH` without a version suffix, plus `llvm-dlltool`. Run `tools/dev/doctor.sh` before configuring. NASM is reserved, not required today. ISO build needs `qemu-system-x86`, `ovmf`, `grub-common`, `grub-pc-bin`, `grub-efi-amd64-bin`, `xorriso`, `mtools`. Build flavors (release-asserts for paranoid production, release-audit for forensic capture, release-lto, debug-ubsan, debug-fast) are documented in [`wiki/tooling/Build-System.md`](wiki/tooling/Build-System.md).

---

## What works · what doesn't (yet)

| Working today | Skeleton / not yet |
|---|---|
| Freestanding PEs (no CRT, direct `int 0x80`) | IPv6 results from `getaddrinfo`, overlapped `WSARecv`/`WSASend` edge cases (STUB, see Win32-Surface-Status ws2_32) |
| Console PEs with CRT: threads, mutexes, events, atomics, `printf`, file I/O. Client-area GDI paint (`FillRect`/`Rectangle`/`TextOut`/`Line`/`Ellipse`/`Polygon`/`BitBlt`; `GetPixel` readback on 32-bit only) | GDI advanced surface: 8x8 bitmap font only, no anti-aliasing, or outline fonts |
| Registry queries against a real Win32-shaped hive | Scrollbar state calls on PE32, DDE (STUB) |
| Windowing: `CreateWindowExA` / `ShowWindow` / `MessageBoxA` land in the compositor; per-window message queues with a real `GetMessage` / `PeekMessage` pump and keyboard VK codes in `WM_KEYDOWN` / `WM_KEYUP` | D3D geometry and compute shaders; D3D9 shaders, depth test and textures; D3D12 on a DXGI swap chain |
| Winsock: synchronous BSD-socket subset (`socket`/`connect`/`send`/`recv`) plus event and IOCP tiers over the kernel TCP stack | `IModalWindow::Show` returns `S_FALSE` (no file-picker UI) |
| `CoCreateInstance` returns real `IFileOpenDialog` / `IFileSaveDialog` objects | GPU-executed Vulkan and Direct3D (rendering is on the CPU) |
| DirectX on the CPU: D3D9/11/12 `Clear` / `Draw*` / `Present`; D3D11/12 run VS/PS DXBC with depth test and texture sampling | |
| Software Vulkan ICD (`vulkan-1.dll`), rendered on the CPU | |
| Real third-party PE (`windows-kill.exe`, 100 imports across 12 DLLs) end-to-end | |
| Production DLLs (counts: wiki/Home.md Project Statistics) | |

Per-DLL, per-function status: [`Win32-Surface-Status`](wiki/reference/Win32-Surface-Status.md).

---

## More

| You want to | Start at |
|---|---|
| Build, boot, hack on it | [Getting Started](wiki/getting-started/Getting-Started.md) |
| Understand the layering | [Architecture Overview](wiki/getting-started/Architecture-Overview.md) |
| Trace a Win32 call from PE → DLL → syscall → driver | [Win32 PE Subsystem](wiki/subsystems/Win32-PE-Subsystem.md) |
| Find a syscall number | [Syscall ABI](wiki/specifications/Syscall-ABI.md) |
| See theme and gfxdemo screenshots | [`docs/screenshots/`](docs/screenshots/) |
| Read the project's history slice-by-slice | [History](wiki/getting-started/History.md) |
| Hack the kernel | [Boot](wiki/kernel/Boot.md) → [Memory](wiki/kernel/Memory-Management.md) → [Scheduler](wiki/kernel/Scheduler.md) |

Downloads: [release ISO](https://github.com/krilliac/duetos/releases/download/latest-release/duetos-release.iso) · [debug ISO](https://github.com/krilliac/duetos/releases/download/latest-debug/duetos-debug.iso) · [specialized flavors](https://github.com/krilliac/duetos/releases/tag/latest-flavors). [`CLAUDE.md`](CLAUDE.md) is the authoritative development guide; the [wiki](wiki/Home.md) is the human-facing digest plus the per-subsystem reference pages.

[![release](https://img.shields.io/github/v/release/krilliac/duetos?display_name=tag&filter=latest-release&label=release)](https://github.com/krilliac/duetos/releases/tag/latest-release)
[![lifetime downloads](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fkrilliac%2Fduetos%2Fstats%2Flifetime-downloads.json)](https://github.com/krilliac/duetos/releases)

[`LICENSE`](LICENSE)
