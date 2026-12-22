# Networking Drivers

> **Audience:** Driver authors, net stack hackers
>
> **Execution context:** Kernel — PCI receive workers woken by MSI-X where one is bound (`8086:10D3`, virtio-net), polling every tick otherwise; IRQ/worker delivery for USB
>
> **Maturity:** v0 Intel e1000/e1000e + Realtek RTL8125/RTL8126 + AMD PCnet + modern virtio-net + USB CDC-ECM + USB RNDIS; PCI wireless is inventory-only

## Overview

Several NIC paths feed the same kernel net stack today:

| Driver | Path | Maturity |
|--------|------|----------|
| Intel e1000 / e1000e (wired) | `kernel/drivers/net/net.cpp` | v0 — packet-I/O profiles enabled only for QEMU identities `8086:100E`, `8086:100F` and `8086:10D3`; restart proven in QEMU (`tools/test/e1000e-msix-smoke.py`, `NIC_RESTART=1`); 10D3 receives by MSI-X, 100E and 100F poll |
| Realtek RTL8125 / Killer E3000 / RTL8126 (wired) | `kernel/drivers/net/rtl8125.cpp` | v0 — vendor `10EC`, any board-vendor subsystem ID and revision; polled rings; not yet proven on real silicon |
| Intel I219 / I210 / I350 / I225 / I226 (wired) | `kernel/drivers/net/intel_wired.cpp` | detection, MAC and link status only; no TX/RX, so no networking |
| AMD PCnet (wired) | `kernel/drivers/net/pcnet.cpp` | v0 — exact `1022:2000` profile with restart-safe polled packet I/O; restart QEMU proof pending |
| virtio-net (wired) | `kernel/drivers/virtio/virtio_net.cpp` | v0 — modern `1AF4:1041` capability transport with restart-safe packet I/O (MSI-X receive, polled without a vector); transitional `1AF4:1000` is inventory-only; restart QEMU proof pending |
| USB CDC-ECM | `kernel/drivers/usb/cdc_ecm.cpp` | v0 — control + data plane |
| USB RNDIS | `kernel/drivers/usb/rndis.cpp` | v0 — control + data plane |
| Intel / Realtek / Broadcom / MediaTek PCI wireless | `kernel/drivers/net/{iwlwifi,rtl88xx,bcm43xx,mt76}.cpp` | inventory candidates only — all functional/MMIO gates closed |
| ath9k_htc (USB wireless) | `kernel/drivers/net/ath9k_htc.cpp` | shell — open-firmware upload |

The e1000 classifier recognizes exact classic/e1000e inventory families, but
full register bring-up is deliberately narrower: `8086:100E` (QEMU
`-device e1000`), `8086:100F` (QEMU `-device e1000-82545em`, driven exactly like
`100E`) and `8086:10D3` (QEMU `-device e1000e`) are the only enabled functional
profiles. Other family members remain inventory-only until their
reset, media, PHY, interrupt, and DMA contracts are verified. AMD PCnet's exact
`1022:2000` profile now uses the same generation-owned stack binding,
operation gate, worker join, DMA-synchronization, and bus-master shutdown proof
as e1000. Modern virtio-net `1AF4:1041` is activated on the registry-assigned
interface only after its staged PCI transport has been revalidated by exact BDF
and capability/BAR fingerprint. Other AMD NIC identities and transitional
virtio-net `1AF4:1000` remain inventory-only.

### DMA isolation (DP-20)

Every wired PCI NIC driver that allocates DMA memory owns an IOMMU DMA
identity: e1000 / e1000e (`net.cpp`), `intel_wired` (I219 / igb / igc; its
bring-up scaffold allocates the rings but never sets Bus Master Enable),
`rtl8125`, `pcnet` and virtio-net call `mm::DmaDeviceAttach` before the first
buffer is allocated, and their descriptor rings and packet buffers come from
`AllocDmaCoherent(dev, ...)`, so under `iommu=strict` the NIC can reach exactly
those pages (plus its firmware unity regions) and nothing else. A failed attach
refuses the bind (`DMA domain attach failed; controller not bound`). Teardown
frees every buffer (each is unmapped, or leaked on an unmap failure) before
`DmaDeviceDetach` destroys the domain, so a stopped NIC is blocked fail-closed.
The PCI Wi-Fi drivers (class 02/80) neither attach a DMA domain nor request
legacy identity, so under `iommu=strict`, the default, their DMA would be
blocked. Today none of them binds a device, so they start no DMA. See
[IOMMU](IOMMU.md#dp-20-per-device-dma-domains-in-strict).

## Realtek RTL8125 / RTL8126 (Wired, v0)

`kernel/drivers/net/rtl8125.cpp` binds Realtek RTL8125, Killer E3000 and
RTL8126 (vendor `10EC`) with any board-vendor subsystem ID and revision
(an all-ones subsystem ID or revision is refused). BAR validation and PCI bus-master disarming
precede MMIO access; coherent RX/TX rings are prepared before DMA is enabled.
The worker is polled and uses the generation-owned `NetInterfaceBinding`,
with descriptor ownership, frame-length, and ring-address bounds checks.
Shutdown closes operations, retires and joins the worker, drains the binding,
disables RX/TX and PCI bus mastering, restores the original safe PCI command,
then frees DMA; failed proofs quarantine and retain the context (for a card
that was pulled see [Vanished cards](#vanished-cards)). The
implementation intentionally performs no PHY, OCP, or firmware writes. Link
state is reported only from the primary-sourced `PHYstatus` bit. DHCP starts
without a carrier too and repeats its request until a cable is there.
RTL8125A firmware/link-management behavior and live traffic are not yet proven
on real silicon; the host contract test does not claim those gates.

The worker takes up to 64 descriptors per pass. When it used all of them it
yields and goes on; otherwise it sleeps one tick.

Sending rings the 16-bit doorbell at `0x90` with bit 0 (queue 0). Bring-up
programs the DMA burst, descriptor fetch, interframe gap and multicast hash
from `rtl8125_contract.h`, in the order and with the values of Linux v6.12
`r8169_main.c`; for the revisions Linux does not list (8125BP, 8125D, unknown)
the pause-slot bit stays off. Not done here, and possibly needed on real cards:
Linux's MAC-OCP writes in `rtl_hw_start_8125`, among them the one that turns the
newer transmit descriptor format off.

Address policy remains outside the driver. RTL8125 publishes `0.0.0.0` like
the other DHCP-capable adapters; `NetStackBindInterfaceOwned` may substitute a
validated `net.static` configuration for the selected interface before the
binding opens. This keeps the Node direct-link address out of hardware code.

## PCI-ID classification (`nic_ids.h`)

All device-ID → family classification lives in
`kernel/drivers/net/nic_ids.h` — a freestanding, constexpr,
host-tested header. Candidate classification feeds inventory and UI labels;
separate backend-match and safe-probe gates control hardware access. Key
properties, pinned by `tests/host/test_nic_ids.cpp` and
`tools/test/test-nic-id-classification-contract.py`:

- **e1000 receive filter (B35):** `E1000EnableDatapath` programs RCTL via
  `E1000RxControlWord()` with MPE (multicast promiscuous), because the
  driver zeroes the MTA on every reset; the NIC therefore delivers all
  LAN multicast to the stack, which has no multicast group-membership
  filter (GAP, see Design-Decisions "e1000 multicast (B35)").
- **The e1000 family classifiers are explicit ID allow-lists**, not
  ranges, while the functional gate contains only `100E`, `100F` and `10D3`.
  Intel's igb (82575/I210/I350), igc (I225/I226), ixgbe
  (82598/82599/X540/X550) and i40e (X710) device IDs interleave with
  the e1000e ID space; those families use queue-based ring register
  files at different offsets and must never receive e1000 register
  writes. They classify to their own inventory-only family tags. Unknown
  Intel IDs also stay inventory-only — the safe failure mode is "no
  driver", never "wrong-register writes".
- **Receive on `10D3`:** MSI-X entry 0 wakes `e1000-rx-poll`, which sleeps on
  the [shared gate](Virtio.md#idle-sleep-of-the-interrupt-driven-tasks) with a
  1 s safety timeout and goes back to a tick poll if an interrupt is lost.
  `e1000-msix=0` on the cmdline forces the poll, for a board whose MSI-X
  misbehaves; `100E` and `100F` have no MSI-X and always poll. The online line ends in
  `mode=msix` or `mode=poll`. Not yet run on a physical 82574L.
- **Wireless candidate tags identify upstream backends**, not operational
  drivers. Realtek's 33 current PCI candidates split into `rtlwifi`, `rtw88`,
  and `rtw89`; rtl8192se uses BAR1 while the other current Realtek PCI modules
  use BAR2. BAR choice remains metadata while the safe-probe gates are closed.
- **Broadcom cannot be flattened by device ID.** The exact 65-ID inventory
  spans b43/SSB, BCMA, and brcmfmac. Raw `4355` requires subsystem
  `14E4:4355`; raw `4365` selects brcmfmac for `14E4:4365` or BCMA for its
  exact Dell/Foxconn/HP tuples. BAR0 is a windowed backplane aperture, not a
  fixed ChipCommon register block; the current generic BAR0 shell has no safe
  probe-eligible device.
- Every accepted ID needs a corresponding upstream `pci_device_id` row or a
  vendor datasheet. Do not inflate support with numeric ranges.

## AMD PCnet (Wired, Restart-Safe v0)

`kernel/drivers/net/pcnet.cpp`. Am79C970A / Am79C973 (PCI 1022:2000).

- Bring-up admits only the exact `1022:2000` identity and a valid I/O BAR,
  keeps PCI bus mastering disabled until coherent rings, the exact stack
  binding, and the worker lease are ready, then enables SWSTYLE 2 DMA.
- RAP/RDP access and TX publication are independently serialized. RX validates
  fragment/error/FCS bounds before injecting through its exact-generation
  `NetInterfaceBinding`; CSR0 runtime causes use explicit write-one-to-clear
  values and never echo control/status reads.
- Both rings have 256 entries (one page of descriptors, 512 KiB of buffers
  each). The worker takes up to 64 descriptors per pass, goes on at once when it
  used all of them, and otherwise sleeps one tick.
- The hash filter accepts every multicast group, like e1000's MPE and with the
  same GAP: the stack has no group-membership filter.
- Shutdown closes new operations, retires and joins the exact poll-worker
  generation, drains the stack receipt, proves STOP with RXON/TXON clear,
  disables bus mastering, restores the safe PCI command value, and only then
  frees DMA. A failed proof retains the context and reports Busy so a later
  `NetShutdown` can retry the quarantine.
- Strict MSVC and Clang sanitizer hosted tests cover descriptor rules, gate and
  lease races, TX reclaim, CSR0 semantics, and teardown ordering. A focused
  QEMU `-device pcnet` restart smoke is still required before claiming runtime
  readiness on the emulator or physical Am79C97x hardware.

## Vanished cards

e1000, PCnet, RTL8125 and the Intel igb/igc scaffold mark a card as gone when
its registers read as all ones. `NetShutdown` can still finish for such a card:

- The poll worker stops touching the card but stays until it is asked to retire
  (`DriverWorkerLeaseFinish`), because a lease that nobody retired cannot be
  acknowledged.
- "Stopped" and "bus master off" cannot be read back from an empty slot.
  `PciFunctionAbsent` (`nic_absent.h`) replaces both proofs: the vendor/device id
  reads as ones four times in a row. Then the rings are freed and `drivers/net`
  can start again.
- Dead registers with a live id are not enough: the function may still write to
  memory, so the driver must show bus mastering off or stays quarantined.

virtio-net does not use this: it keeps its DMA memory after an `0xFF` status.

## USB Network (CDC-ECM + RNDIS)

USB-attached Ethernet adapters present through xHCI. Both path types
register a netif identical in interface to the PCnet one — the net
stack does not know whether packets came from PCIe or USB.

USB network adapters bind by themselves, at boot and on hot-plug, but not
while the sign-in screen is up
([USB](USB.md#automatic-binding-network-and-bluetooth)). `usbnet probe` tries
every device by hand, CDC-ECM first, then RNDIS.

See [USB](USB.md) for the class-driver details.

## Wireless Driver Shells

Firmware source classification, open-firmware candidates, and closed-blob handling are tracked in [Wireless and GPU Firmware Research](Wireless-Firmware.md).


The wireless sources live as flat files under `kernel/drivers/net/`
(`iwlwifi.cpp`, `rtl88xx.cpp`, `bcm43xx.cpp`, `mt76.cpp`,
`ath9k_htc.cpp`). PCI candidate identification is wired into inventory, but
the four PCI hardware shells fail closed before BAR mapping or MMIO:

- **iwlwifi** (Intel Wi-Fi, PCIe)
- **rtl88xx** (Realtek, PCIe)
- **bcm43xx** (Broadcom, PCIe)
- **mt76** (MediaTek MT7615/7663/7915/7916/7921/7922/7925/7927 PCIe
  candidates, including exact companion-function and alternate-vendor rows)
- **ath9k_htc** (Qualcomm Atheros AR9271 / AR7010, USB — the
  canonical open-firmware Wi-Fi target; firmware is uploaded over
  USB control transfers via the `core::FwLoad` path). As in Linux
  `hif_usb.c`, every `FIRMWARE_DOWNLOAD` chunk goes to the shared download
  base `0x501000` + offset for both chips; only `FIRMWARE_DOWNLOAD_COMP`
  differs, naming the chip's entry address (AR9271 `0x903000`, AR7010
  `0x906000`, wValue `0x9030` / `0x9060`). The chip, and so the entry
  address, comes from the USB VID/PID match; the image size is only checked
  against that chip's band, because the two bands overlap on 56-96 KiB
  (`AthHtcFirmwareParse`, `AthHtcBuildUploadPlan`,
  `tests/host/test_ath9k_htc_target_w3scg.cpp`)

Offline parsers, 802.11 frame helpers, crypto/MLME scaffolds, ring structures,
and self-tests exist, but they are not evidence of a functional PCI driver.
No PCI wireless candidate is marked online, mapped for the dormant shell, or
authorized to upload firmware. A backend becomes functional only after its
full PCI identity, BAR/core enumeration, firmware, DMA, interrupt, and shutdown
contracts are implemented and verified — see
[Roadmap](../reference/Roadmap.md#wireless--real-hardware-verification).

## Network Stack

The kernel net stack (`kernel/net/`) sits above the netif interface
and is shared by every driver above. See
[Network Stack](../networking/Network-Stack.md).

Shell commands `ifconfig`, `dhcp`, `route`, `netscan`, `net` exercise
the stack from the kernel shell — see [Shell Commands](../reference/Shell-Commands.md).
The taskbar's bottom-right network flyout exposes the same status
through a hover-preview popup.

## Known Limits / GAPs

- **Wireless data plane on live silicon** is not implemented — PCI candidates
  are inventory-only and the dormant per-vendor shells do not access hardware.
  A full software data plane (GCMP-128
  802.11 ↔ 802.3 bridged into the IP stack, DHCP + ping over the
  encrypted link) is functional against the fake-AP loopback harness;
  see [Wireless 802.11](Wireless-80211.md).
- **No NIC bonding / failover**.

## Wave 23 Commodity Wired NIC Expansion (`intel_wired`, `rtl8125`)

- **Intel Wired Controllers (`kernel/drivers/net/intel_wired.{h,cpp}`):** Adds controller classification and MMIO bring-up/quiesce/health-poll paths for `I219` (Modern PCH I219-LM/V), `igb` (82575/82576/82580/I350/I210/I211), and `igc` (I220/I221/I225/I226 2.5GbE) distinct from the QEMU-emulated `e1000` profiles in `net.cpp`, plus expanded PCI ID classification in `nic_ids.h` and `rtl8125.{h,cpp}` depth (`test_nic_hw_wave23`). For the Intel parts this is detection, MAC and link status only: `driver_online` stays false and Bus Master stays off, so they send and receive nothing on any hardware. RTL8125/RTL8126 traffic on physical silicon is not yet proven.

## Related Pages

- [Driver Overview](Driver-Overview.md)
- [USB](USB.md) — host controller for CDC-ECM and RNDIS
- [Network Stack](../networking/Network-Stack.md)
- [Live Internet Verification](../networking/Live-Internet.md)
