# USB Mass Storage

USB sticks, card readers and USB disks are driven over the USB Mass
Storage Bulk-Only Transport (BOT 1.0) and registered as block devices
`usbmsc0` .. `usbmsc3`. GPT, FAT32 and the shell (`lsblk`, `lsgpt`,
`mount`) see them like any other disk.

Code:

| File | Role |
|---|---|
| `kernel/drivers/usb/msc_scsi.{h,cpp}` | CBW / CSW and SCSI CDB builders and parsers (READ/WRITE(10)/(16), READ CAPACITY, REQUEST SENSE, ...). |
| `kernel/drivers/usb/msc_bot.{h,cpp}` | Pure BOT command engine: one command as CBW -> data -> CSW over transport callbacks, the BOT recovery rules, identify, chunked block I/O, SYNCHRONIZE CACHE. Host-tested. |
| `kernel/drivers/usb/msc_usb.{h,cpp}` | Kernel glue: xHCI transport, the `usb-msc` worker task, block registration, detach. |

## Binding

xHCI enumeration flags a device whose configuration carries a Mass
Storage / SCSI / Bulk-Only interface (`DeviceState::msc_ready`). The
`usb-msc` worker task (started by `MscInit` right after `XhciInit`)
scans the device table once a second through
`XhciEnumerateDeviceTokens` and `XhciDeviceHasMassStorage` (routing all
transfers by globally unique device token so multiple xHCI controllers
with overlapping slot IDs never collide), so devices of any other class
see no extra EP0 traffic. A device is bound on the second scan that sees
it, so the enumerator has finished any composite (HID) `SET_CONFIGURATION`
first.

Bring-up, under the driver's lifecycle mutex:

1. Re-fetch the configuration descriptor and pick the interface with
   `MscSelectTransportProtocol(..., allow_uas=false)`.
2. `SET_CONFIGURATION` (skipped when a composite HID function already
   configured the device), `SET_INTERFACE` when the BOT interface is not
   alt 0, then `XhciConfigureBulkEndpoint` for the bulk pair.
3. Identify LUN 0: INQUIRY (direct-access only), TEST UNIT READY up to 20
   times 100 ms apart (UNIT ATTENTION is cleared with REQUEST SENSE;
   MEDIUM NOT PRESENT gives up at once), READ CAPACITY(10), and (16) only
   when (10) reports 0xFFFFFFFF (many sticks stall 16-byte CDBs).
4. Register the block device and print the boot sentinel
   `[usb-msc] online name=usbmsc0 slot=.. handle=.. blocks=.. bs=.. vendor=.. product=.. lba0-crc32=..`.

A device that fails bring-up is not retried until it re-enumerates (new
xHCI device token).

## I/O

- Reads use READ(10) below LBA 2^32 and READ(16) above; writes use
  WRITE(10) / WRITE(16) the same way. One SCSI command carries at most
  64 KiB. `MscBotCommand` validates `dCSWDataResidue` against
  `dCBWDataTransferLength` and actual USB bytes moved (BOT 1.0 §6.5/§6.7);
  any nonzero residue fails fixed-length block READ/WRITE, while
  excessive/inconsistent residue triggers Reset Recovery. Writes never
  replay on UNIT ATTENTION; reads retry at most once only on a
  non-media-change reset UA (`ASC 0x29`). Medium/capacity/LUN change UAs
  (`ASC 0x28`/`0x2A`/`0x3A`/`0x3F`) poison `MscBotSession::media_changed`
  so the worker retires the stale block device and re-identifies the new
  medium with fresh geometry.
- Every transfer is staged through 16 separate 4 KiB DMA frames per
  device (CBW, data phase and CSW in turn), allocated within the host
  controller's DMA address width (`XhciDeviceAllows64BitDma` /
  `AllocateFrameInRange` + `XhciPhysRangeAllowed`). With less memory the
  device binds with fewer frames and needs more transfers per command.
- A data phase of up to 64 KiB is one chained transfer: one doorbell and
  one completion wait (`XhciBulkSubmitChainByToken`; it was 16 of each).
  A chain that meets the end of the 256-entry ring is cut there and the
  rest follows as a second transfer. The 5 s transfer timeout covers the
  whole chain.
- A failed transfer counts only the pages before the one it failed on, so
  babble or a torn packet never matches a clean CSW.
- The block `flush` hook sends SYNCHRONIZE CACHE(10); a device that
  rejects it as ILLEGAL REQUEST reports `kBlockFlushUnsupported`.
- Writes refuse under `no-disk-write` in the engine and in
  `MscBuildCbwWrite10`, in addition to the block layer's own check, its
  write guard and the owned-write chokepoint.
- The block cookie encodes (binding index, epoch) and is never
  dereferenced. A retire bumps the epoch after it drained the binding's
  `UsbClassGate`, so an op that races an unplug fails with -1 instead of
  reaching a rebound device.
- USB disks are never crash-dump targets: the panic dump writers are the
  NVMe and AHCI drivers, which look up only their own block handles
  (`GptFindCrashDumpRegion`), so no panic path runs USB I/O.

## Recovery

The engine follows BOT 1.0:

| Event | Action |
|---|---|
| STALL on the CSW (5.3.3) | Clear Bulk-In HALT, read the CSW once more. |
| STALL in the data phase (6.7) | Clear that pipe's HALT, still read the CSW. |
| CBW not accepted, invalid / mis-tagged CSW, phase error (5.3.4) | Reset Recovery: Bulk-Only Mass Storage Reset, then clear both HALTs. |
| Reset Recovery fails | Session **lost**: every later command fails with no traffic. |
| A transfer times out | The transport reclaims the TD (`XhciEndpointRecover`: Stop / Set TR Dequeue) and reports an error, which runs Reset Recovery. Only an unreclaimable timeout **wedges** the session. |

Every xHCI error completion is treated as a halt (xHCI 4.10.2). Clearing
a halt goes through `XhciEndpointRecover`: on a Halted host endpoint it
issues Reset Endpoint + Set TR Dequeue and then
`CLEAR_FEATURE(ENDPOINT_HALT)`, so host and device data toggles restart
together. A host endpoint that was not Halted gets no device-side
`CLEAR_FEATURE` (see GAPs).

The worker retires a lost, wedged, or medium-changed binding (block
device unregistered; a wedged session's frames stay quarantined under
its device token until a late `MscDetachDevice(token, dma_released=true)`
reclaims it, and a medium-changed device re-identifies cleanly on
subsequent scans instead of being permanently rejected). A device stuck
in `XhciDeviceDetachPending` is deferred up to 15 scans (15 s) before
being force-retired.

## Detach

`MscDetachDevice(token, dma_released)` runs next to the CDC-ECM, RNDIS and
btusb detach callbacks in `XhciPortDetach` and in `XhciShutdown`'s device
retire loop, so an xHCI restart retires USB disks the same way. It closes
and drains the binding's gate (7 s bound: longer than one 5 s bulk
transfer plus its reclaim), unregisters the block device, prints
`[usb-msc] detached - block device unregistered`, and frees the staging
frame once the gate is idle and Disable Slot completed. If the gate drain
times out while a block op is still inside `BulkStaged`, `RetireBinding`
keeps `staging`/`xfer_token` valid until `ReapRetiredFramesLocked`
observes the gate idle (no null dereference or UAF), then frees or
quarantines the frame. A lock-free pre-check keeps devices this driver
never touched from waiting on a bring-up in progress, while still letting
a late `MscDetachDevice(token, true)` reclaim frames quarantined during
early-unplug retirement. A binding whose device token changed without a
detach (reset underneath) is retired by the worker's next scan with its
frame quarantined.

A stick pulled during early boot, before the 1 Hz ui-ticker runs the xHCI
health and hotplug sweep, is noticed by the transport instead: a bulk
timeout (and a BOT reset request) first sweeps the root ports with
`XhciHealthPoll()`, and a slot that no longer names the bound device wedges
the session at once. Without that sweep, Reset Recovery's EP0 request
busy-spins its full timeout against the empty port on the single boot CPU
(measured: the boot-time GPT probe stalled about 36 s). The worker then
retires the binding; `XhciPortDetach` finds nothing left to detach.

The block-registry change wakes the system-volume hotplug watcher
(`fs/system_volume.h`): after the settle window it GPT / FAT32 probes a
newly plugged stick but never selects it as the system volume.

## Tests

- `tests/host/test_usb_msc_bot.cpp` (ctest `usb_msc_bot`): the engine over
  a mocked BOT stick (identify paths, READ CAPACITY(16) fallback and
  READ(16)/WRITE(16) past 2^32, chunking, CSW residue validation,
  medium-change UA & no write replay, CSW and data-phase STALL,
  mis-tagged CSW and phase error, lost and wedged sessions with zero
  traffic afterwards, no-disk-write refusal, SYNCHRONIZE CACHE,
  WRITE(10) bytes).
- `tests/host/test_usb_msc_lifecycle.cpp` (ctest `usb_msc_lifecycle`):
  real `msc_usb.cpp` lifecycle tests covering timed-out detach frame
  preservation until gate idle, early-unplug quarantine + late detach
  reclaim, bounded `detach_pending` fallback, non-AC64 >4 GiB rejection,
  swapped-media re-identification, multi-controller overlapping slot
  IDs, one doorbell per 64 KiB, a chain cut short, a stall in the middle,
  an unplug with a chain in flight and a partial staging area.
- `tests/host/test_xhci_ep_recover.cpp` (ctest `xhci_ep_recover`): the
  chain on the ring: TRB flags and TD Size, short packet and stall in the
  middle, the ring's end, reclaim, refused segments.
- `tests/host/test_xhci_lifecycle_w3sc2.cpp`: `XhciPortDetach` calls
  `MscDetachDevice` with the device's exact token and `dma_released`
  before the record's pages are released.
- `tools/test/usb-msc-smoke.sh` and `tools/test/usb-msc-early-unplug-smoke.sh`
  (CI tool-smoke legs): QEMU usb-storage on qemu-xhci comes online as
  `usbmsc0`, its LBA 0 CRC32 matches the image, and QMP `device_del`
  verifies both normal post-ticker detach (`MscDetachDevice`) and
  early-boot in-flight removal (`MSC_EARLY_UNPLUG=1`).

## GAPs

Each is a `// GAP:` marker in the code:

- UAS (protocol 0x62) is never selected: the xHCI driver has no bulk
  stream contexts. UAS devices run over their alt-0 BOT interface.
- LUN 0 only (no GET MAX LUN): multi-slot card readers expose their first
  slot.
- Direct-access LUNs only: optical (MMC) media is not bound.
- A card reader with no medium is rejected until re-plugged (no
  media-change polling).
- Every transfer is copied through the staging frames; no DMA from the
  caller's buffer.
- A host endpoint that was not Halted cannot have its toggle reset in
  place, so Reset Recovery sends no device-side `CLEAR_FEATURE` for it; a
  device-side halt the host has not observed yet is cleared when the next
  transfer stalls. Revisit with a Configure Endpoint drop+add helper.

## Related Pages

- [USB (xHCI + Class)](USB.md)
- [Storage (NVMe + AHCI)](Storage.md)
- [FAT32](../filesystem/FAT32.md)
