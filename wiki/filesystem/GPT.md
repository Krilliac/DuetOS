# GPT (GUID Partition Table)

> **Audience:** FS authors
>
> **Execution context:** Kernel — process context, called once per disk at probe
>
> **Maturity:** v0 — primary header + entries, CRC-validated

## Overview

`kernel/fs/gpt.{h,cpp}` parses GPT partition tables on storage devices
and hands each partition to the FS backend layer for FS-type
identification.

## Validation

1. **Protective MBR**: read sector 0, require the `0x55AA` signature and
   at least one of the four entries with type `0xEE`. Its start and length
   are not checked, so a hybrid MBR is accepted.
2. **Primary GPT header**: read sector 1, validate signature
   (`EFI PART`), header CRC, header size, my-LBA == 1.
3. **Partition entry array**: read the entry array starting at the
   header's `partition_entry_lba`, validate the array CRC.
4. **Walk entries**: each non-zero `partition_type_guid` entry is a
   live partition. Yield `(start_lba, end_lba, type_guid, name)` to
   the FS-detect layer.

## CRC Validation

Both the header CRC and the entry-array CRC are validated. A mismatch
on either is hard-rejected; we do **not** fall through to the backup
header at the end of the disk in v0 (that path is straightforward to
add when a real workload demands recovery from primary corruption).

## Entry trust checks

After the CRCs pass, every in-use entry must lie inside the header's
`first_usable_lba..last_usable_lba` window (so it can never cover the
protective MBR, the header, the entry array or the backup structures) and must
not overlap any other in-use entry; both sides of an overlap are dropped, since
a conflicting table gives no reason to trust either claim. The window itself
comes from the header, so a header is rejected outright when its usable range
is inverted, when `partition_entry_lba` is below 2, when `first_usable_lba` is
not past both the header (`my_lba`) and the end of the primary entry array, or
when `last_usable_lba` reaches the backup entry array at the disk tail. Host proof:
`tests/host/test_lg_gpt_entry_trust.cpp`.

## Known Limits / GAPs

- **No backup header fallback.** Primary header is the source of
  truth.
- **Records are keyed by block generation (C-U11).** Each `Disk`
  record stores the `BlockDeviceGeneration` of its handle at probe time.
  A detach (which also unregisters the partition views) or a re-attach
  bumps the generation, so `GptDisk` hides the stale record and
  `GptProbeAllBlockDevices` (per-handle attempted generation, not a
  sticky bit) and the system-volume late storage pass probe the
  re-attached disk again, which brings its `<parent>pN` views back. A
  full registry reuses the highest stale slot that no newer live record
  of the same handle follows ("newest record wins" holds).
  `GptFindCrashDumpRegion` takes the handle's live generation from a
  lock-free panic-safe read and accepts only the newest record with that
  generation; a stale record fails closed. The re-probe only happens while the late storage pass runs (the
  settle window after the last block-registry change, see
  `fs/system_volume.h`); a disk re-attached after that window closes
  shows no partitions until the next probe-all. Host test:
  `tests/host/test_gpt_reattach_reprobe_w3u_c1.cpp`.
- **Installer orchestration shipped** (see
  `kernel/fs/installer.{h,cpp}` +
  `kernel/shell/shell_storage.cpp::CmdInstall`). The
  `install <handle> INSTALL` shell command lays down a 3-partition
  layout (ESP, system, crash-dump) backed by `GptInitDiskForGeneration`,
  formats ESP + system with `Fat32Format`, and mounts the result.
  Crash-dump partition uses `kDuetCrashDumpTypeGuid` so the
  panic-time NVMe / AHCI dump path discovers it via
  `GptFindCrashDumpRegion` next boot. The installer then stages the GRUB
  EFI image, both slot kernels and `grub.cfg` on the ESP; see
  [Boot Slots, Installer Integration](Boot-Slots.md#installer-integration).

## Capability / Privilege Surface

GPT parsing runs in the kernel at probe time, before any user
process exists — it is not reachable from a guest binary and has no
`kCap*` gate of its own. The destructive `install` path that writes
a new GPT layout is driven by the kernel shell, which is itself a
privileged native context. See
[`security/Capabilities.md`](../security/Capabilities.md).

## Related Pages

- [VFS](VFS.md)
- [Storage (NVMe + AHCI)](../drivers/Storage.md)
- [FAT32](FAT32.md)
- [ext4](ext4.md)
