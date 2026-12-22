# Boot Path

> **Audience:** Kernel hackers
>
> **Execution context:** Kernel — boot CPU, IRQ-disabled until APIC online
>
> **Maturity:** Active

## Overview

The supported release boot path takes the system from either BIOS or UEFI
firmware through GRUB's Multiboot2 handoff to a fully-initialised kernel
running the scheduler with drivers probed. The order is intentionally strict
— partially-live subsystems must not be exposed before their dependencies are
alive.

## Boot path (x86_64)

```
BIOS firmware -> GRUB BIOS loader --+
                                      +-> GRUB `multiboot2`
UEFI firmware -> GRUB EFI loader  ----+-> kernel entry
   -> per-CPU bringup
   -> init process
```

The required supported release path is **GRUB + Multiboot2**. The hybrid ISO
boots both SeaBIOS and UEFI firmware (OVMF in QEMU; native firmware on real
hardware) from a single image. `boot/grub/grub.cfg` selects the kernel with
`multiboot2`, while `grub-mkrescue` supplies the BIOS and EFI GRUB boot images.
"UEFI boot" in the VM and release documentation describes the firmware profile;
it does not mean the kernel was loaded by DuetOS's direct UEFI loader.

### GRUB heap headroom (`duetos_heap_headroom`)

Every menu entry calls `duetos_heap_headroom` between `multiboot2` and
`boot`, and every grub.cfg a `tools/` script generates inlines the same
line. It builds and frees a 1 MiB string. The reason is a GRUB 2.12
x86_64-efi defect: the multiboot2 `boot` path calls `ExitBootServices`
(OVMF then clears `SystemTable->BootServices`) and afterwards allocates the
relocator's two ~33 KiB scan arrays. If no free heap block is that large,
GRUB grows its heap through the NULL `BootServices` pointer, the CPU runs
zero bytes from physical 0, and OVMF prints `#UD` at RIP ~0x2129 with no
kernel banner. The free block GRUB has left depends on the kernel ELF's
layout. A release-asserts kernel 2 MiB larger than `main` failed 10 of 10
local boots (`main`: 10 of 10 booted). The 1 MiB free block made after the
loader has placed every chunk covers those allocations.
`tools/test/test-grub-heap-headroom-contract.py` (ctest + CI) fails when an
entry or generator drops the line. `tools/qemu/firmware-boot-rate.sh`
measures the pass rate of a kernel ELF across fresh smoke ISOs.

The native `boot/uefi/BOOTX64.EFI` is an **experimental** path that exists
today through Phase B.3.
Phase A locked the toolchain (the firmware accepts the image and
`efi_main` prints a banner via `ConOut` + COM1); **Phase B.1** added the
file-system probe and ELF header validation (`LoadedImage →
SimpleFileSystem → \duetos-kernel.elf`, `Elf64_Ehdr` checks); **Phase
B.2** loads the `PT_LOAD` segments at a random 2 MiB-aligned KASLR slide
and builds a versioned `DuetosBootInfo` plus a synthesized Multiboot2
snapshot; **Phase B.3** runs a retry-safe `ExitBootServices`, switches CR3
and jumps to `entry_uefi` in `boot.S`. `tools/test/uefi-smoke.sh` checks
every phase marker and the kernel's handoff marker under OVMF, but that
smoke is optional (`SKIP` without qemu/OVMF) and not a required CI gate,
so GRUB + Multiboot2 remains the supported release contract. See
[`UEFI-Loader.md`](UEFI-Loader.md) for the full phase breakdown.

## Kernel execution order at boot

```
Early console
   -> GDT / IDT
   -> frame allocator (physmem map ingest)
   -> heap (kheap)
   -> paging
   -> ramfs / VFS mounts
   -> ACPI
   -> LAPIC
   -> timekeeper
   -> periodic timer (100 Hz)
   -> scheduler online
   -> PCI + storage drivers
   -> SMP AP bringup
```

### Bring-up dependency chain

```
MMU before scheduler context switches
-> scheduler before user threads
-> PCI enumeration before device-class probes
-> block / network / input before higher services
-> core services before Win32 translator workloads
```

## What a release boot does not do

Probe programs, demo listeners and test traffic belong to test builds (boot
self-tests on: the debug, `debug-fast` and `release-audit` presets). A release
boot brings the machine up and nothing else. The decisions are pure functions in
`kernel/core/boot_optins.h`, pinned by `tests/host/test_boot_optins.cpp`.

| Work | Test build | Release build |
|------|------------|---------------|
| Probe programs (`hello_native`, `nat_calc`, `nat_sysinfo`, `duet-pkg`, `netd_probe`, `pty_probe`) | autostart | `svc start <name>` |
| `netd` echo daemon (127.0.0.1:7777) | autostart | `svc start netd`; the service-manifest launch skips it too and reports `reason=test-build-only` |
| Mock `DuetOS-ISP` Wi-Fi backend | on | `mockisp=1` |
| Live internet probe (DNS, ping, HTTP GET) | bare metal; `netsmoke=force` under a hypervisor | `netsmoke=force` |
| NIC test broadcast frame | on | off |

### Serial trace and the byte budget

A release boot logs at Warn, and the routine raw serial breadcrumbs follow
the same setting (`core::SerialTraceEnabled`): `[sched] created task`, the
`[as]` and `[proc] release:` teardown lines, `[acpi] step=` and the RSDP
walk, the PCI device table, fault-domain registrations, the FAT32 directory
listing and the CMOS dump. The `[tick-irq]` heartbeat prints at 5 s and
then every 60 s instead of every 5 s. `loglevel=d` on the boot command line
brings all of it back (`t`, `d`, `i`, `w`, `e` or the full word); use it
first when a release boot wedges early.

`tools/test/boot-serial-budget.py <serial.log>` fails when the bytes from
the kernel's first line to "All subsystems online" exceed the budget
(40 KB); the `autologin refused on release kernel` CI job runs it on the
shipped kernel's boot log.

### Unexplained warnings and errors

The same job then runs
`tools/test/boot-log-analyze.sh --strict-warnings <serial.log>`, which also
fails on any `[W]`, `[E]` or `[C]` line that no
regex in `tools/test/boot-log-warn-allowlist.txt` explains. Each entry there states
why a healthy boot of the harness may print it. A state that is merely
expected (a sensor a VM does not model, a blank disk) is not listed: the
kernel logs it at Info, and keeps the warning for real hardware. A new
such line therefore needs a fix, a lower level, or an entry with its reason.
Use the flag on healthy boots only, not on fault-injection runs.

## Boot stack high-VMA alias

The boot stack is mapped twice during early boot — once at the
identity-mapped low address used by the AP entry trampoline and once at
the higher-half VMA the kernel actually runs at. Without the alias,
the first task switch out of the boot context double-faults on the
first user CR3 load (the in-flight stack pointer dereferences a
no-longer-mapped low VA).

## A/B kernel slots

DuetOS supports redundant A/B kernel images on the ESP so a botched
kernel update can't brick the box. The installed-disk
`/boot/grub/grub.cfg` is **generated from the slot state**
(`boot_slot::GrubCfgGenerate`): one `menuentry` per slot (each with
the matching `slot=a` / `slot=b` cmdline arg) plus a legacy
system-partition entry. The static `set default` is the active
slot and the static `set fallback` is `"2"`, the legacy entry only.
While an install is pending with tries left, a grubenv counter
script switches `default` (and `fallback`) to the pending slot. The
state itself lives in `/boot/duetos-slot.cfg`, a small key=value
file:

```
active=a
pending=b
tries_remaining=3
last_healthy=a
```

At install time `kernel/fs/installer.cpp` writes the embedded
kernel to slot A and slot B (byte-for-byte read-back validation),
makes slot B pending via `BeginInstall`, and persists both files through
the shared `installer::PersistSlotState` bridge. The running kernel
learns its slot from the `slot=` cmdline arg
(`kernel/core/boot_bringup.cpp`). When the heartbeat thread starts
(`kernel/diag/heartbeat.cpp`) it loads the persisted record and
charges this boot one attempt against a pending install
(`updater::UpdaterBeginBootAttempt`); after the first heartbeat delay
— the boot path reached steady state — it confirms the running slot
healthy against the reloaded record (`UpdaterConfirmBootHealthy`) and
re-persists, which regenerates the cfg so `set default` follows the
promotion. A pending kernel that hangs or panics before confirming
stays halted until someone resets the machine, and each such boot
costs a try. GRUB also counts tries, in `/boot/grub/grubenv`, before
the kernel can die. When none are left GRUB boots the active slot and
that kernel records the rollback (see
[Boot Slots](../filesystem/Boot-Slots.md) for the limits).

### Inspecting + administering slots

The kernel shell exposes:

- `slotinfo` — print the in-RAM `CurrentState` (active, pending,
  last_healthy, tries_remaining).
- `bootslot install <a|b> <kernel-path>` — flip `pending` to
  the named slot (caller stages the ELF beforehand). Requires admin.
- `bootslot rollback` — force `Rollback`: restore `last_healthy`,
  clear `pending`. Requires admin.
- `bootslot force-fail` — test-only: write `tries_remaining=0`
  and reboot. Useful for verifying the bootloader's rollback path
  from inside a running system. Requires admin.

### Source map

| File | Purpose |
|---|---|
| `kernel/fs/boot_slot.{h,cpp}` | State machine, serialise / parse, `LoadVia` / `SaveVia` callback ABI, `GrubCfgGenerate`, self-test. |
| `kernel/diag/heartbeat.cpp`   | `BootSlotStep()` drives the boot-path accounting (attempt charge, health confirm) under the FAT32 best-effort lock. |
| `kernel/fs/updater.cpp`       | `UpdaterBeginBootAttempt` / `UpdaterConfirmBootHealthy`: load the ESP record, reconcile with the running slot, persist. |
| `kernel/shell/shell_bootslot.cpp` | `slotinfo` + `bootslot` shell commands. |
| `kernel/fs/installer.cpp`     | Stages the slot A and slot B kernels, `FindBootSlotVolume` + `PersistSlotState` (state file + generated `grub.cfg`). |
| `boot/grub/grub.cfg`          | Dev-build (ISO) grub.cfg — appended static slot-a / slot-b entries for QEMU exercises. |

## Verification

The end-to-end "did it boot" gate is `tools/test/ctest-boot-smoke.sh`.
It always exercises an ISO generated by `grub-mkrescue` and a Multiboot2
`grub.cfg`. Release CI runs the driver in required mode, where a missing
prerequisite, missing serial output, or timeout is a failure rather than a
skip, and separately runs the release binary's `bringup` profile through the
same GRUB + Multiboot2 handoff. A clean comprehensive boot prints the
"ProductName=DuetOS" smoke line and runs through
the registry / fopen test (`reg_fopen_test`): success is the line
`[reg-fopen-test] all checks passed` and exit rc 0. See [QEMU Smoke Tests](../tooling/QEMU-Smoke.md).

## Related Pages

- [Memory Management](Memory-Management.md) — paging, frame allocator, kheap
- [Scheduler](Scheduler.md) — when the scheduler comes online
- [PCIe Enumeration](../drivers/PCIe-Enumeration.md) — first driver step
- [SMP AP Bringup Scope](../advanced/SMP-AP-Bringup-Scope.md)
