# FAT32

> **Audience:** FS authors
>
> **Execution context:** Kernel — process context
>
> **Maturity:** Read + bounded write (including cluster-chain growth); LFN checksum validation live

## Overview

`kernel/fs/fat32*.cpp` reads **and writes** FAT32 partitions for
interoperability with Windows-formatted media. Read paths are live;
write paths are live for in-place writes, offset writes with bounded
cluster-chain growth, append, and file create / delete / rename. Sparse
writes are deliberately rejected; callers must grow the file explicitly.

## Threading & Locking Model

All FAT32 ops run in process context and are polling-synchronous
against the block device — none sleep across DMA. The write path is
**not reentrant**: `fat32_write.cpp` reads and rewrites the FAT
through a single file-static scratch buffer (`g_scratch`), so two
concurrent writers on the same volume would corrupt each other's
FAT updates. Today the only callers are the single shell thread and
the single-threaded boot init; an SMP write workload would need a
per-volume lock around the mutators before sharing `g_scratch`.

## Capability / Privilege Surface

FAT32 writes are gated by `kCapFsWrite` and reads by `kCapFsRead`.
The gate is enforced in the **syscall layer**, not in `kernel/fs/`:
the Linux ABI checks it in
`kernel/subsystems/linux/syscall_io.cpp`,
`kernel/subsystems/linux/syscall_fs_mut.cpp`, and
`kernel/subsystems/linux/syscall_file.cpp`; the Win32 ABI gates it
centrally through `SyscallGate` (`cap_table.def`). The FS backend
trusts that the gate already ran. See
[`security/Capabilities.md`](../security/Capabilities.md).

## Long File Name (LFN) Walker

FAT32 stores long filenames as a chain of 32-byte LFN entries
preceding each short 8.3 entry. The walker:

1. Iterates LFN-prefix entries in order.
2. Computes the per-fragment **checksum** against the trailing SFN
   (Short File Name).
3. If the checksum matches, the LFN is canonical.
4. If the checksum mismatches (orphaned LFN run), falls back to the
   8.3 SFN.

This matches Windows' validation rule and avoids returning garbage
filenames from a corrupted directory.

## Cluster Walking

Cluster chains are walked through the FAT (file allocation table) in
the standard manner. The driver reads the FAT in 4 KiB chunks
(matching NVMe's natural granularity).

## Geometry Validation & Foreign-FAT Read-Only Interop Mount

Every FAT32 volume-building and I/O path validates BPB geometry through the
freestanding `ValidateGeometry` predicate in
[`kernel/fs/fat32_geometry.h`](../../kernel/fs/fat32_geometry.h):

- `bytes_per_sector` is a power of two `>= 512` and matches the underlying block device's native sector size.
- `sectors_per_cluster` is a nonzero power of two and `bytes_per_sector * sectors_per_cluster <= sizeof(g_scratch)` (checked in 64-bit arithmetic to prevent 32-bit wraparound).
- `reserved_sectors >= 1`, `num_fats >= 1`, `fat_size_sectors >= 1`, `root_cluster >= 2`.
- `reserved_sectors + num_fats * fat_size_sectors` fits in `u32` (`ComputeDataStartSector`) and equals `data_start_sector`.
- `total_sectors >= data_start_sector` (prevents `u32` underflow in cluster-count math).

Boot auto-adoption (`Fat32Probe`) remains strictly **inert-by-default**: only
volumes carrying both DuetOS ownership markers (`kDuetOsVolumeId` +
`kDuetOsVolumeLabel`, verified via `Fat32VolumeIsDuetOsOwned`) are registered as
writable volumes and added to `BlockOwnedRegionAdd`.

For deliberate interop reads of foreign media (Windows ESP, Linux FAT, USB
sticks), use the explicit opt-in read-only helpers:
`Fat32MountForeignReadOnly(block_handle, &idx)` or
`VfsMountForeignFat32ReadOnly(mount_point, block_handle, &idx)`. Both:

1. Run full `ValidateGeometry` before touching the FAT or directory chains.
2. Always register at a volume slot `>= 1` (**never slot 0**, even when no DuetOS-owned volume is present), so `Fat32Volume(0)` and boot persistence sinks can never target a foreign partition.
3. Mark `Volume::read_only = true` (and `MountEntry::read_only = true`), causing every FAT32 write, create, delete, truncate, mkdir, rmdir, rename, replace, and TRIM entry point to refuse immediately.
4. Never call `BlockOwnedRegionAdd`, keeping the block-layer owned-write chokepoint closed on the foreign partition.

## Known Limits / GAPs

- **In-place + offset-write + append + create + delete + rename write paths
  shipped** — `Fat32WriteInPlace`, `Fat32AppendAtPath`,
  `Fat32WriteAtPath`, `Fat32CreateAtPath`, `Fat32DeleteAtPath`,
  `Fat32RenameAtPath`, exercised by Notes / Files / Screenshot /
  session restore. `Fat32WriteAtPath` may extend the cluster chain but
  rejects sparse writes (`offset > current size`). Every write computes
  its end with subtraction-first checked arithmetic and rejects anything
  beyond FAT32's 32-bit file-size ceiling before allocating or patching
  metadata.
- **Stage-first config replacement** — `Fat32ReplaceAtPathPreservingOld`
  creates the new bytes under a distinct staging name, reads them back,
  flushes them, and only then removes the old final name. A failure before
  that boundary leaves the old file untouched; a later create/readback
  failure leaves the verified staging file for recovery. Session persistence
  uses `SESSION.TMP` this way and promotes it back to `SESSION.CFG` on boot.
  FAT32 still has no journal or atomic rename-over-existing primitive, so a
  sudden power loss may leave both names. The final name remains authoritative
  when both exist (the delete-old boundary was not crossed); staging is used
  only when the final name is absent.
- **No FAT16 / FAT12 fallback.** FAT32 only.
- **exFAT lives in [`kernel/fs/exfat.{h,cpp}`](../../kernel/fs/exfat.h)**
  as a sibling backend — probe + root-directory walk are wired
  today. See the [exFAT page](exFAT.md) for that backend's scope
  and limits.
- **Cross-volume rename rejected** by `Fat32RenameAtPath` and the
  file-route layer — the operation has no atomic primitive within
  one volume's FAT, so cross-volume rename would require copy +
  delete with rollback. Same volume rename is fully supported.

## Durability and TRIM

`Fat32Sync(volume)` routes `BlockDeviceFlush` through to the
underlying NVMe/AHCI/virtio-blk backend so a successful return
means metadata is on non-volatile media, not just in the
controller's volatile write cache. `Fat32DeleteAtPath` and
`Fat32TruncateAtPath` call this internally on success, so a
power-cut after a successful unlink can no longer leave the
volume in a "FAT updated but dir-entry deletion lost" half-state.

`Fat32Trim(volume)` walks the FAT, coalesces contiguous runs of
free clusters, and hands each run to `BlockDeviceDiscard`. The
underlying backend turns this into an NVMe DSM Deallocate / AHCI
DATA SET MANAGEMENT TRIM / virtio-blk DISCARD command, depending
on which device is mounted. Drives the `fstrim <volume-index>`
shell command.

`FreeClusterChain` coalesces just-freed clusters into the
longest contiguous run and discards each before returning, so
even an automatic `unlink` issues the trim hint on SSDs without
the caller having to know.

## Related Pages

- [VFS](VFS.md)
- [exFAT](exFAT.md) — sibling backend for ≥ 32 GiB volumes.
- [Mount Registry](Mount-Registry.md) — FAT32 is wired into the per-FsType vtable.
- [Storage (NVMe + AHCI)](../drivers/Storage.md)
- [GPT](GPT.md) — partition discovery
