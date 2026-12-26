# UEFI Loader

> **Audience:** Kernel hackers, anyone working on the boot path
>
> **Execution context:** Pre-kernel — runs in UEFI firmware, x86_64
> long mode, Microsoft x64 ABI, identity-mapped, Boot Services live.
>
> **Maturity:** Phase A, ELF-header probe B.1, and full Phase B.2–B.3
> handoff with 2 MiB-aligned KASLR + OVMF smoke verification shipped;
> GRUB + Multiboot2 remains supported for BIOS/ISO boots.

## Status

The UEFI loader lives in `boot/uefi/` and produces `BOOTX64.EFI`,
the PE32+ image a UEFI firmware loads from `EFI/BOOT/BOOTX64.EFI`
on a FAT32 ESP. **The direct loader is experimental.** The supported path
is firmware -> GRUB -> Multiboot2. The direct loader boots the kernel in
`tools/test/uefi-smoke.sh`, with a random 2 MiB-aligned KASLR slide into
`entry_uefi` in `kernel/arch/x86_64/boot.S`; that smoke is not a required
CI gate.

The loader phases:

| Phase | Scope | Status |
| ----- | ----- | ------ |
| **A**     | Toolchain + ABI proof. `efi_main` prints a banner via `ConOut->OutputString` + COM1, calls `BootServices->Stall`, halts. | ✅ Shipped |
| **B.1**   | File-system probe + ELF header validation. Walks `image_handle → LoadedImage → DeviceHandle → SimpleFileSystem → root → \duetos-kernel.elf`, reads the 64-byte `Elf64_Ehdr`, validates magic / class / endianness / `EM_X86_64` / `e_phnum`, logs `e_entry`. | ✅ Shipped |
| **B.2**   | Scan `GetMemoryMap`, pick random 2 MiB-aligned KASLR slide in a 64 MiB window (`RDRAND`/TSC entropy) via `AllocatePages`, load `PT_LOAD` segments, capture GOP framebuffer + ACPI RSDP into versioned `DuetosBootInfo` (`boot/uefi/boot_info.h`), build 4-level page tables + synthesized Multiboot2 snapshot. | ✅ Shipped |
| **B.3**   | Retry-safe `ExitBootServices`, switch CR3, jump to `entry_uefi` in `boot.S`, update `KaslrGetKernelSlide` + `FrameAllocatorInit` layout reservation, and pass `tools/test/uefi-smoke.sh` under OVMF. | ✅ Shipped |

## Why two phases

A UEFI loader exercises a fundamentally different toolchain
than the rest of the kernel: Microsoft x64 calling convention
(RCX/RDX/R8/R9 — not the System V order kernel C++ uses),
PE/COFF output (not ELF), `lld-link` driver (not `ld.lld`),
`-fshort-wchar` so the wide-string literals in the loader
compile to UCS-2 (UEFI's CHAR16) instead of the Linux UTF-32
default.

Landing all of that plus a real kernel handoff in one slice
would conflate "did I get the toolchain right?" with "did I
get the kernel handoff right?" — two failure modes that look
identical at a serial console (silent boot). Phase A locks the
toolchain so Phase B's bring-up failures all live in one
place: the kernel-loading half.

## Build

```
cmake --preset x86_64-release
cmake --build build/x86_64-release --target duetos-uefi
ls -l build/x86_64-release/boot/uefi/BOOTX64.EFI
```

The CMake target lives in `boot/uefi/CMakeLists.txt`. It does
**not** use the kernel's freestanding-ELF toolchain file
(`cmake/toolchains/x86_64-kernel.cmake`); that pins
`--target=x86_64-unknown-none-elf`, which is wrong for UEFI.
Instead the directory drives `clang` and `lld-link` directly
via `add_custom_command` with `--target=x86_64-unknown-windows`.

The flags reflect the loader's freestanding stance — see
`boot/uefi/CMakeLists.txt` for the full list with per-flag
rationale comments.

## Experimental smoke-testing in QEMU + OVMF

```
# One-time install (from CLAUDE.md's live-test runtime tooling)
sudo apt-get install -y qemu-system-x86 ovmf

# Stage the EFI binary on a virtual FAT32 ESP and boot it
mkdir -p /tmp/duetos-esp/EFI/BOOT
cp build/x86_64-release/boot/uefi/BOOTX64.EFI /tmp/duetos-esp/EFI/BOOT/
# the loader reads the kernel from the ESP root (build the kernel first)
cp build/x86_64-release/kernel/duetos-kernel.elf /tmp/duetos-esp/
qemu-system-x86_64 -m 2G \
  -bios /usr/share/OVMF/OVMF_CODE.fd \
  -drive format=raw,file=fat:rw:/tmp/duetos-esp \
  -nographic -serial mon:stdio -no-reboot
```

OVMF prints firmware banners, picks `EFI/BOOT/BOOTX64.EFI`
from the ESP, hands control to `efi_main`, and the loader's
banner ("`DuetOS UEFI loader v0 (Phase B: ELF + KASLR + direct handoff)`")
should appear on the OVMF console, followed by the kernel booting. This
manual run is not the release gate: that is
`tools/test/ctest-boot-smoke.sh`, which boots through GRUB + Multiboot2.

## Anatomy

```
boot/uefi/
├── CMakeLists.txt   — clang+lld-link custom commands, MS x64 + PE32+
├── boot_info.h      — versioned DuetosBootInfo handed to entry_uefi
├── efi_types.h      — minimal hand-rolled UEFI type surface
├── elf_types.h      — Elf64 header / program-header types for B.1–B.2
└── main.cpp         — efi_main: banner, ELF load + KASLR, page tables,
                       ExitBootServices retry loop, CR3 switch + handoff
```

`efi_types.h` is hand-rolled rather than vendoring EDK2 / gnu-efi
headers — the freestanding project owns its include tree, and the
slice of UEFI surface needed by Phase A is small enough that
hand-rolling each protocol is cheaper than maintaining a
vendored header. Phase B appended `EFI_LOADED_IMAGE_PROTOCOL`,
`EFI_SIMPLE_FILE_SYSTEM_PROTOCOL`, `EFI_FILE_PROTOCOL`, `EFI_GRAPHICS_OUTPUT_PROTOCOL`,
and the `GetMemoryMap` / `AllocatePages` / `ExitBootServices` boot service
prototypes.

## Phase B handoff choice

The kernel's existing entry — `kernel/arch/x86_64/boot.S:_start` —
expects a 32-bit Multiboot2 handoff (`eax = 0x36d76289`,
`ebx = mbi struct phys addr`). UEFI hands control in 64-bit
long mode, so the loader has two viable strategies:

1. **Multiboot2 shim**: synthesize a Multiboot2 info structure
   from the UEFI memory map / GOP framebuffer / kernel cmdline,
   drop the CPU back to 32-bit protected mode, jump to `_start`.
   Pros: zero kernel-side change. Cons: the "drop back to PM"
   dance is fragile and discards the long-mode setup the firmware
   already paid for.
2. **Native UEFI handoff**: define a new kernel entry that
   accepts a DuetOS-shaped boot info structure in 64-bit long
   mode. Add an `entry_uefi` symbol to `boot.S` that branches
   in past the 32-bit setup. Pros: clean, fast, plays well with
   the firmware's identity map. Cons: requires a small kernel-side
   change (one new entry + boot-info structure shape).

Phase B took option 2: `entry_uefi` in `boot.S` receives the
`DuetosBootInfo` physical address in 64-bit long mode. The loader still
synthesizes a Multiboot2 snapshot alongside it so the kernel's existing
Multiboot2 consumers keep working unchanged.

## Related

- [`Boot.md`](Boot.md) — full boot path including kernel-side bring-up.
- [`boot/grub/grub.cfg`](../../boot/grub/grub.cfg) — the GRUB
  configuration today's bootable ISO ships with.
- `wiki/reference/Design-Decisions.md` — entry covering the
  Phase A / Phase B split.

## Multiboot memory map truncation

If the synthesised Multiboot mmap buffer fills before every UEFI descriptor is emitted, the loader stops, writes `[uefi-b3] WARN: multiboot mmap buffer full, memory map truncated` to COM1, and `mmap_total_bytes` is the sum of the usable bytes in the entries actually emitted (not the whole firmware map). Memory past the cut, including reserved and ACPI ranges, is not described to the kernel, and the boot info carries no truncation flag. See the Design-Decisions entry "Early memory-map fidelity".
