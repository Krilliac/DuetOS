# Driver Overview

> **Audience:** Driver authors, kernel hackers
>
> **Execution context:** Kernel — drivers can be IRQ-context, softirq, or process
>
> **Maturity:** Mixed — see per-driver pages

## Overview

DuetOS drivers live under `kernel/drivers/`, organised by device class.
Each driver is responsible for stating its execution context (IRQ /
softirq / process) at the top of its header. The driver framework is
deliberately monolithic-style for hot paths — drivers compile into the
kernel image and call kernel APIs (`mm::*`, `sched::*`, `pci::*`)
directly.

## Device Classes

| Class | Path | Notable drivers |
|-------|------|-----------------|
| PCI bus | `kernel/drivers/pci/` | PCIe enumeration |
| VirtIO | `kernel/drivers/virtio/` | Shared transport + virtio-rng, blk, net, console, balloon, input, scsi and vsock (scsi and vsock attach but have no block-layer or socket consumer yet) |
| Storage | `kernel/drivers/storage/` | NVMe, AHCI, RAID, SDHCI (`sdhci_blk`; PCI 08h/05h binding in `sdhci_pci`) |
| USB | `kernel/drivers/usb/` | xHCI host + HID/MSC/CDC-ECM/RNDIS/UAC/BTUSB. UVC, Printer and the USB4 Connection Manager (`usb4_pci` NHI) are protocol code and self-tests only; no real device is driven yet |
| Network | `kernel/drivers/net/` | Intel e1000/e1000e (only `8086:100E`, `8086:100F` and `8086:10D3`), Realtek RTL8125/RTL8126, AMD PCnet (wired; virtio-net is in `virtio/`). Intel I219/igb/igc are detected but carry no traffic. PCI Wi-Fi (mt76 / iwlwifi / rtl88xx / bcm43xx) is inventory only; ath9k_htc (USB) is a firmware-upload shell |
| GPU | `kernel/drivers/gpu/` | virtio-gpu; Intel/AMD discovery + bring-up; NVIDIA discovery-only (GSP staging, no GPU register writes) |
| Audio | `kernel/drivers/audio/` | Intel HDA |
| Input | `kernel/drivers/input/` | PS/2 keyboard/mouse, HID keyboard/mouse/gamepad, IME, built-in Precision Touchpads over I2C (`i2c_hid*`, decoded by `touchpad_hid`; unverified on silicon). USB Precision Touchpads are not driven yet |
| TTY | `kernel/drivers/tty/` | POSIX PTY master/slave pairs (`/dev/ptmx`, `/dev/pts/*` via `devpts`); reached from the Linux ABI (`devpts_linux`) and from the native ABI (`devpts_native` file handles + `SYS_PTY_IOCTL`, see [Native-Apps](../tooling/Native-Apps.md)) |
| Video | `kernel/drivers/video/` | Framebuffer, compositor primitives, theme, ConsoleMux, OSK |
| Power | `kernel/drivers/power/` | Reboot / shutdown |
| IOMMU | `kernel/drivers/iommu/` | Intel VT-d + AMD-Vi DMA remapping — see [IOMMU](IOMMU.md) |
| MEI | `kernel/drivers/mei/` | Intel Management Engine Interface (HECI) — see [ME/PSP Mitigation](../security/ME-PSP-Mitigation.md) |
| PSP | `kernel/drivers/psp/` | AMD Platform Security Processor probe — see [ME/PSP Mitigation](../security/ME-PSP-Mitigation.md) |
| NPU | `kernel/drivers/npu/` | Intel AI Boost / AMD XDNA inference accelerator probe — see [Neural Engine](Neural-Engine.md) |

The **VirtIO bus** is the canonical entry point for guest workloads
running under QEMU / KVM / cloud hypervisors — every cloud /CI
environment exposes paravirtualised devices instead of real PCH
NICs or NVMe controllers. `VirtioInit()` walks every modern VirtIO
PCI function (vendor `0x1AF4`, device `0x1040..0x107F`), maps the
common / notify / isr / device cfg cap regions through `mm::MapMmio`,
runs the reset → ACK → DRIVER → FEATURES_OK → DRIVER_OK status
dance, and dispatches by class to the per-device probe. There are
probes for `virtio-rng`, `blk`, `net`, `console`, `balloon`,
`input`, `scsi` and `vsock` (virtio-gpu is handled in
`drivers/gpu/`): virtio-blk does read/write/flush/discard and
virtio-net wires the RX/TX queue pair into the kernel net stack,
while scsi and vsock attach but have no block-layer or socket
consumer yet. See
[VirtIO](Virtio.md) for the per-device detail.

## Hardware Target Matrix

The kernel uses these tiers for vendor matching across drivers; per
class, tier 1 is the "must work" target, tier 2 the "nice to have",
tier 3 the dev/QEMU-only path.

| Class | Tier 1 | Tier 2 | Tier 3 (dev) |
|-------|--------|--------|--------------|
| CPU | Intel x86_64 (Coffee Lake → Sapphire Rapids), AMD Zen+ | Intel pre-Coffee Lake, AMD pre-Zen+ | QEMU TCG |
| GPU | Intel iGPU (Gen9+), AMD Radeon (GFX9+), NVIDIA (Turing+) | Older Intel/AMD/NVIDIA | virtio-gpu |
| NIC | Realtek RTL8125/RTL8126 | Realtek rtl8169, Broadcom bcm57xx | Intel e1000/e1000e, AMD PCnet, virtio-net |
| Wi-Fi | iwlwifi (Intel), rtl88xx, bcm43xx | (none yet) | (none) |
| USB | xHCI 1.0+ | EHCI (legacy fallback) | (none) |
| Storage | NVMe, AHCI/SATA | (legacy IDE deferred) | virtio-blk |
| Audio | Intel HDA | AC'97 (deferred) | (none) |

## Driver Lifecycle

1. **Bus enumeration** discovers candidate devices (PCI walks the bus,
   USB enumerates after the host controller comes up).
2. **Probe** matches each device against registered drivers via
   `(vendor, device)` pairs or class codes.
3. **Init** maps MMIO BARs, sets up rings/queues, registers IRQ
   handler, exposes the device-class interface (block / netif /
   input / framebuffer / etc.).
4. **Use**: kernel subsystems and userland reach the device through
   the device-class interface, never through driver-internal symbols.

Per the [anti-bloat checklist](../tooling/Anti-Bloat-Guidelines.md):
**every driver must be probed**. A `probe()` that compiles but isn't
called from a bus enumerator is dead code. Either wire it in or
delete it.

## Threading Rules

- **IRQ handlers**: must not sleep, must not allocate from sleeping
  paths, must not hold a sleeping mutex. Defer real work to a
  bottom-half or worker thread.
- **DMA**: no driver holds a sleeping mutex across DMA. Use the
  appropriate softirq / completion primitive.
- **MMIO mappings**: `mm::MapMmio` is the only sanctioned way to
  reach device registers — it sets `kPageCacheDisable` (PCD)
  automatically.

## Capability Surface

Most drivers expose their capabilities through the kernel's syscall
gates (`SYS_FILE_*` for storage, `SYS_SOCK_*` for net, `SYS_GDI_*` /
`SYS_WIN_*` for the video path). They are not directly reachable from
userland. See [Subsystem Isolation](../kernel/Subsystem-Isolation.md).

<!-- AUTO:driver_list -->
| Class | Source files | Path |
|-------|--------------|------|
| `audio` | 7 | `kernel/drivers/audio/` |
| `gpu` | 34 | `kernel/drivers/gpu/` |
| `input` | 16 | `kernel/drivers/input/` |
| `iommu` | 6 | `kernel/drivers/iommu/` |
| `mei` | 1 | `kernel/drivers/mei/` |
| `net` | 26 | `kernel/drivers/net/` |
| `npu` | 1 | `kernel/drivers/npu/` |
| `pci` | 3 | `kernel/drivers/pci/` |
| `power` | 2 | `kernel/drivers/power/` |
| `psp` | 1 | `kernel/drivers/psp/` |
| `serial` | 1 | `kernel/drivers/serial/` |
| `storage` | 7 | `kernel/drivers/storage/` |
| `tpm` | 9 | `kernel/drivers/tpm/` |
| `tty` | 4 | `kernel/drivers/tty/` |
| `usb` | 33 | `kernel/drivers/usb/` |
| `video` | 70 | `kernel/drivers/video/` |
| `virtio` | 11 | `kernel/drivers/virtio/` |
| `watchdog` | 1 | `kernel/drivers/watchdog/` |
<!-- /AUTO:driver_list -->

_The driver inventory above is auto-synced by `docs/sync-wiki.sh sync`
from the `kernel/drivers/<class>/<name>` directory tree._

## Related Pages

- [PCIe Enumeration](PCIe-Enumeration.md) — first driver step at boot
- [Storage (NVMe + AHCI)](Storage.md)
- [USB (xHCI + class)](USB.md)
- [Networking Drivers](Networking-Drivers.md)
- [Graphics Drivers](Graphics-Drivers.md)
- [Audio](Audio.md)
- [Input](Input.md)
