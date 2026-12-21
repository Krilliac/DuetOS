# Hardware Passthrough (Route A: QEMU + VFIO; Route B: Windows VMM)

> **Audience:** Contributors testing DuetOS drivers against real PCIe hardware without reflashing a bare-metal test machine.
>
> **Execution context:** Route A runs on a native Linux host with QEMU/KVM and `vfio-pci`; Route B targets `duetos-vmm` on Windows via WHP virtual PCI (status below).
>
> **Sibling docs:** [QEMU Smoke Tests](QEMU-Smoke.md), [Running on VMs](Running-on-VMs.md), [Dev-Host Setup](Dev-Host-Setup.md), [In-House Windows VMM](Windows-VMM.md).

## Route A: QEMU + VFIO (native Linux)

`tools/qemu/run.sh` launches the same q35 machine as every smoke, keeping all emulated fixture devices attached, and adds one or more real host PCI devices via `--vfio <BDF>` (repeatable) or `DUETOS_VFIO="<BDF>[,<BDF>...]"`:

```bash
tools/qemu/run.sh --vfio 0000:03:00.0
DUETOS_VFIO=0000:03:00.0,0000:04:00.0 tools/qemu/run.sh
DUETOS_VFIO=0000:03:00.0 tools/test/profile-boot-smoke.sh hw-passthrough build/x86_64-debug
```

Each address becomes `-device vfio-pci,host=<BDF>,id=vfioN`.

The `hw-passthrough` profile in `tools/test/profile-boot-smoke.sh` is a host-only alias over the kernel's `bringup` profile (no kernel `smoke=hw-passthrough` token):
- boots `bringup` under the same strict boot verdict and lockdep gate as every other profile;
- asserts that each passed-through device's `vid=0x000000000000<vvvv>(...) did=0x000000000000<dddd>` PCI enumeration line appears in the guest serial log, plus any `;`-separated `DUETOS_HW_EXPECT` lines;
- writes `build/<preset>/smoke-hw-passthrough.devices` with each BDF, its `vendor:device` and PCI class, and every matching guest log line;
- exits `2` (`SKIP`) when `DUETOS_VFIO` is unset or host preflight fails;
- exits `1` (`FAIL`) if a device shares its `vendor:device` with a model QEMU already emulates (the marker would be vacuous).

**Real-hardware targets:**
- native WinSock smokes (DP-16);
- NVMe and AHCI panic writers and command-timeout recovery on real controllers;
- real `e1000` / `iwlwifi` / `xHCI` hardware.

### Host requirements

- **Native Linux boot.** WSL2 cannot do VFIO: it has no host IOMMU access and no `/dev/vfio`.
- **CPU virtualization and IOMMU enabled in firmware** (Intel VT-x + VT-d, or AMD-V + AMD-Vi).
- **Host kernel IOMMU enabled.** Intel: add `intel_iommu=on iommu=pt` to the host kernel cmdline. AMD: enabled by default. Verify with `dmesg | grep -iE 'DMAR|AMD-Vi'` and `ls /sys/class/iommu/`.
- **KVM.** `/dev/kvm` must be readable and writable. With `--vfio`, `run.sh` pins `accel=kvm` and refuses to fall back to TCG (`DUETOS_ACCEL` overrides).
- **A spare device in its own IOMMU group:** a second NIC, a PCIe xHCI card, or a disposable NVMe controller.
- **Never the primary GPU.** `tools/qemu/vfio-args.sh` refuses any device with `boot_vga=1`.

> **Data-loss warning:** DuetOS storage self-tests and panic/crash writers write to disks they find. `tools/qemu/vfio-args.sh` refuses mass-storage controllers (PCI class `0x01xxxx`) unless `DUETOS_VFIO_ALLOW_STORAGE=1` is set. Only pass through a wiped, disposable disk.

> **Network warning:** A passed-through NIC gives the guest real network egress, unlike QEMU's SLIRP. Put the NIC on an isolated network segment before running DRSH or WinSock smokes.

### 1. Find the device and its IOMMU group

```bash
lspci -nnD | grep -iE 'ethernet|nvme|usb|sata'
for g in /sys/kernel/iommu_groups/*; do
  echo "group ${g##*/}:"
  for d in "$g"/devices/*; do echo "  $(lspci -nns "${d##*/}")"; done
done
```

Every other endpoint in the device's IOMMU group must also be detached from its host driver (`vfio-pci`, `pci-stub`, `pcieport`, or unbound). If the group contains a device the host needs, move the test card to another PCIe slot; do not rely on an ACS-override kernel.

### 2. Bind to `vfio-pci`

```bash
BDF=0000:03:00.0
sudo modprobe vfio-pci
echo vfio-pci | sudo tee /sys/bus/pci/devices/$BDF/driver_override
[ -e /sys/bus/pci/devices/$BDF/driver ] && echo $BDF | sudo tee /sys/bus/pci/devices/$BDF/driver/unbind
echo $BDF | sudo tee /sys/bus/pci/drivers_probe
readlink /sys/bus/pci/devices/$BDF/driver   # .../vfio-pci
```

### 3. Permissions and locked memory

VFIO pins all guest RAM (`DUETOS_RAM`, default `512M`). Either run as root, or:
- grant read/write access to `/dev/vfio/vfio` and `/dev/vfio/<group>` (e.g. `sudo chown "$USER" /dev/vfio/<group>`);
- raise the locked-memory limit (`ulimit -l unlimited` or `/etc/security/limits.conf`).

`run.sh` warns when a non-root caller's `ulimit -l` is smaller than guest RAM.

### What the launcher checks (fail closed)

`tools/qemu/vfio-args.sh` runs before any OVMF, ISO, or disk-image work:
- the PCI address is hex `[DDDD:]BB:DD.F` (4-8 hex digit domain), preventing injection into QEMU's comma-separated `-device` spec;
- `/dev/kvm` is readable and writable (unless `DUETOS_ACCEL` overrides);
- the device exists under `/sys/bus/pci/devices/<BDF>` and is bound to `vfio-pci`;
- it is not the host's `boot_vga=1` primary GPU;
- its PCI class is readable and not mass storage (`0x01xxxx`) unless `DUETOS_VFIO_ALLOW_STORAGE=1`;
- it belongs to an IOMMU group with no peer held by another host driver;
- `/dev/vfio/vfio` and `/dev/vfio/<group>` are both readable and writable.

When combined with `DUETOS_IOMMU_DEVICE=1`, `run.sh` enables `intel-iommu,intremap=off,caching-mode=on`, which QEMU requires for assigned devices behind an emulated VT-d.

### Caveats

- **Emulated devices stay attached.** The guest sees both the passed-through device and QEMU's emulated NVMe, AHCI, e1000e, xHCI, virtio, and HDA models. `hw-passthrough` refuses any device whose `vendor:device` collides with those emulated IDs (for example a real Intel 82574L `8086:10d3`).
- **Device reset.** Some consumer cards lack FLR and fail to reset cleanly across runs; rebind the card or reboot the host between runs.
- **Exported `DUETOS_VFIO` applies to every `run.sh` call**, including CTest boot smokes. Set it per invocation rather than exporting it globally.
- **Not in CI.** `hw-passthrough` needs physical hardware and is never placed in a CI smoke matrix.

### Restore the host driver

```bash
echo | sudo tee /sys/bus/pci/devices/$BDF/driver_override
echo $BDF | sudo tee /sys/bus/pci/drivers/vfio-pci/unbind
echo $BDF | sudo tee /sys/bus/pci/drivers_probe
```

## Route B

**Windows VMM (`duetos-vmm` + WHP vPCI):** `duetos-vmm` currently has no PCI bus (`0xCF8`/`0xCFC` falls through to the all-ones read path in `Vmm::HandleIoPort` in `tools/vmm/src/vmm.cpp`) and does not call the WHP virtual-PCI API.

`tools/vmm/probe-vpci.ps1` checks the Windows SDK `WinHvPlatform.h` declarations, runtime `WinHvPlatform.dll` exports (all seven vPCI functions, matching `ProbeVpciSupport()` in `tools/vmm/src/whp.cpp`), OS edition/build, and Hyper-V DDA cmdlet availability. An opt-in `-DismountLocationPath` parameter (elevated, spare device only) disables the PnP device, tests `Dismount-VMHostAssignableDevice`, and guarantees remount plus re-enable in a `finally` block.

| Host | Date | OS / build | sdk | api | dda | verdict |
|---|---|---|---|---|---|---|
| Windows 11 dev host (read-only) | 2026-12-21 | Microsoft Windows 11 Pro, build 26200 (producttype=1, client) | `10.0.26100.0` declares 7/7 | complete (7/7 exports present) | Hyper-V DDA cmdlets absent (`not-attempted`) | Route B blocked; keep the GAP, use Route A (QEMU+VFIO) |

**Step 2 gate:** `api=complete` plus `dda=dismount-ok` are necessary conditions only. Step 2 opens with a `WHvAllocateVpciResource` + `WHvCreateVpciDevice` trial in a throwaway partition (recording its `HRESULT`); the ECAM/BAR/MSI bus model is built only if that trial returns `S_OK`. Full VMM details live in [In-House Windows VMM](Windows-VMM.md#pci-and-device-assignment-route-b).
