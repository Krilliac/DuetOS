# Running DuetOS on VMs (QEMU / VMware / VirtualBox / bare metal)

> **Audience:** Anyone booting DuetOS outside the canonical QEMU harness
>
> **Execution context:** Host (hypervisor config) + on-target (serial log)
>
> **Maturity:** v0 — config matrix derived from in-tree driver + hypervisor-detection coverage

> **See also:** to run/debug DuetOS on **Windows** via the bespoke
> in-house hypervisor (no QEMU, with Visual Studio source-level
> kernel debugging), see [In-House Windows VMM](Windows-VMM.md).

## TL;DR

DuetOS needs **no hypervisor-specific code** to boot — it already
classifies the CPUID hypervisor vendor (`arch/x86_64/hypervisor.cpp`:
KVM / TCG / **VMware** / VirtualBox / Hyper-V / Xen / Parallels / …).
What it *does* need is a VM configured with **virtual hardware it has
drivers for**. Pick the controllers below and it boots; pick the
hypervisor defaults and it won't find its disk.

The storage rule is **AHCI (SATA) or NVMe**. The supported hybrid ISO can
start GRUB on either BIOS or UEFI firmware; UEFI is the preferred VM profile
because it also exercises GOP, but it is not a requirement for the supported
GRUB + Multiboot2 kernel handoff.

## Driver coverage (what the VM may expose)

| Class | DuetOS has | DuetOS does NOT have |
|---|---|---|
| Storage | **AHCI/SATA**, **NVMe** | LSI Logic SCSI, VMware PVSCSI, virtio-blk-as-boot |
| NIC | Intel **82540EM** (8086:100E), **82545EM** (8086:100F) and **82574L** (8086:10D3), AMD **PCnet** (1022:2000), modern **virtio-net** (1AF4:1041), Realtek **RTL8125** / **RTL8126** (any board-vendor subsystem; not proven on real silicon) | vmxnet3, transitional virtio-net (1AF4:1000), other Intel parts (inventory only) |
| USB | **xHCI** + USB HID; **PS/2** kbd/mouse | EHCI/UHCI-only setups |
| Display | **UEFI GOP** linear FB on UEFI; Bochs VBE on BIOS; **VMware SVGA II** and **virtio-gpu** (mode setting, damage updates, DPMS); Intel/AMD/NVIDIA (real HW) | SVGA II 3D and hardware pointer; VirtualBox VBoxVGA / VBoxSVGA (PCI `80EE:BEEF`, firmware framebuffer only) |
| Firmware | **UEFI or BIOS**, both through GRUB + Multiboot2; UEFI is the preferred VM profile | direct `BOOTX64.EFI` kernel handoff (experimental, not a CI gate) |
| Entropy/mem | virtio-rng, virtio-balloon (QEMU) | (optional; absent elsewhere is harmless) |

## Per-hypervisor config

### QEMU (canonical — `tools/qemu/run.sh`)

Already correct: q35 + OVMF (UEFI firmware) + the hybrid GRUB/Multiboot2 ISO,
`-device nvme` + `-device ahci`,
`-device e1000e`, `-device qemu-xhci`, `-smp 4` (default since this
branch), serial → stdout, auto `kvm:tcg`. Nothing to do. See
[QEMU Smoke Tests](QEMU-Smoke.md).

Real PCI devices (spare NIC / NVMe / xHCI) can be passed through to the QEMU guest on a native Linux host: see [Hardware Passthrough](Hardware-Passthrough.md).

### VMware (Workstation / Fusion / ESXi)

Generate a ready `.vmx` with `tools/vm/make-vmware-vmx.sh` (see its
header). Required settings:

- **Firmware:** `firmware = "efi"`
- **Disk:** SATA (`sata0`) or NVMe (`nvme0`) — **never** the default
  `lsilogic` / `pvscsi`
- **NIC:** `ethernet0.virtualDev = "e1000e"` (not `vmxnet3`)
- **USB:** xHCI controller on (`usb_xhci.present = "TRUE"`)
- **Serial → file:** `serial0.fileType = "file"`,
  `serial0.fileName = "duetos-serial.log"` — this is the diagnostic
  channel every analysis rig consumes; without it you are blind
- **vCPUs:** `numvcpus = "4"` for real SMP scaling (VMware uses
  hardware virt, so this measures true scaling — unlike QEMU/TCG)
- **Display:** `svga.present = "TRUE"` (the generator writes it) gives
  the SVGA II adapter; the log shows `[svga2] online mode=...` and
  Settings -> Display can switch resolution. The driver is live-tested
  under QEMU `-vga vmware` only, not yet inside a VMware product. The
  driver takes over the framebuffer the firmware set up; with firmware
  that has none for this adapter (Debian's OVMF under QEMU) DuetOS stays
  on the serial console

### VirtualBox

`VBoxManage modifyvm <vm> --firmware efi --nic1 nat
--nictype1 82540EM --storagectl "SATA" --add sata
--uartmode1 file <path>`; attach the ISO to the SATA controller.
82540EM and 82545EM are the two e1000 choices the driver binds; other Intel
adapter types are listed but get no packet I/O. Add
`--graphicscontroller vmsvga` for the SVGA II adapter (runtime
resolution change; not yet tested inside VirtualBox). With `vboxvga` or
`vboxsvga` the desktop stays on the firmware framebuffer.

### Bare metal

Boot the hybrid ISO through its GRUB path (UEFI preferred; BIOS supported).
This is not the experimental direct `BOOTX64.EFI` loader. It works if storage is
AHCI/NVMe; this is the project's actual target (commodity
Intel/AMD/NVIDIA). Networking needs a NIC from the table above; modern
Intel wired NICs (igb, igc, I219) are detected but carry no traffic
yet. Capture COM1 with a
USB-UART for the same post-mortem flow.

## Getting the boot log out (the part that matters for debugging)

Every triage tool keys off the COM1 serial transcript, not the
launcher. Once you have it as a file from *any* of the above:

```bash
tools/test/boot-log-analyze.sh path/to/duetos-serial.log
```

That runs the full regression scan (panics / oops / lockdep /
self-tests / phase timings / stress summary / hypervisor + SMP
banner) and exits non-zero on a non-deliberate failure, so it works
as both a human report and a CI/scripted gate — independent of
whether the log came from QEMU, VMware, VirtualBox, or real silicon.

For the narrower question "where did this boot stop?" — most
useful when triaging a hang rather than a panic — there's a
sibling consumer that reads the same log:

```bash
tools/test/boot-progress-localizer.sh path/to/duetos-serial.log
```

It walks a canonical ordered list of boot sentinels (QEMU banner →
phase=earlycon → phase=physmem → … → bringup-complete → SmpStartAps
entry → [smp] online → userland) and reports the LAST one reached
plus the FIRST one NOT reached. Pairs with the "fix anything you
surface" workflow: a single command tells you whether to look at
the heap path or the SMP path next, instead of grepping by hand.

For a live boot under your control (vs a captured log from
somewhere else), `tools/qemu/babysit-boot.sh [timeout]` wraps the
canonical `tools/qemu/run.sh` invocation: on timeout-without-
completion, it auto-runs the localizer plus boot-log-analyze and
writes a single diagnosis report to `/tmp/babysit-<timestamp>.txt`.
Use it as the canonical "run a boot and tell me whether anything
broke" entry point — the report contains everything a follow-up
session needs to pick up the investigation without re-deriving the
greps.

For host-CPU profiling and SMP load scaling on QEMU specifically,
see `tools/qemu/cpu-probe.sh` and
`tools/qemu/smp-loadtest-compare.sh` (their headers document the
TCG-vs-KVM accelerator caveat — a true scaling number needs
hardware virt, which VMware/VirtualBox/KVM provide and TCG does
not).
