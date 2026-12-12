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
  sudden power loss may leave both names (each operation is crash-ordered, see
  [Crash consistency](#crash-consistency-durable-ordering)). The final name
  remains authoritative when both exist (the delete-old boundary was not
  crossed); staging is used only when the final name is absent.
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
controller's volatile write cache. A device that reports no flush
support (`kBlockFlushUnsupported`, e.g. virtio-blk without
`VIRTIO_BLK_F_FLUSH`) counts as success there: it has nothing more to
commit.

`Fat32Trim(volume)` walks the FAT, coalesces contiguous runs of
free clusters, and hands each run to `BlockDeviceDiscard`. The
underlying backend turns this into an NVMe DSM Deallocate / AHCI
DATA SET MANAGEMENT TRIM / virtio-blk DISCARD command, depending
on which device is mounted. Drives the `fstrim <volume-index>`
shell command. Every release of a published chain also discards its
runs (after a flush, below); rollback frees of never-published clusters
do not, and `Fat32Trim` recovers those hints.

## Crash consistency (durable ordering)

A write cache may persist ANY subset of the writes issued between two
flushes, in any order, so issue order alone proves nothing. The driver
enforces two invariants with flushes (`Fat32Barrier`,
`fat32_write_internal.h`):

- **I1 publish** - a write that makes clusters reachable (a record's first
  cluster or size, a FAT link from a published chain) is issued only after a
  flush covering those clusters' FAT marks and contents.
- **I2 release** - a write that makes clusters allocatable (FAT entry -> 0,
  discard) is issued only after a flush covering the removal of the last
  reference to them.

W = write, F = flush:

| Operation | Order | A crash leaves |
|---|---|---|
| Create | data + FAT marks -> F -> record | nothing (+ leak) or the whole file |
| Append / extend | (first cluster: F -> record) ; each link from the tail: F (skipped when tail and new cluster share a FAT sector) -> link ; F -> size | old or new file |
| Delete | W record 0xE5 -> F -> FAT zeros -> F -> discard | intact file, or gone + leak |
| Truncate to 0 | W record (first 0, size 0) -> F -> zeros -> F -> discard | old, or empty + leak |
| Shrink | W size -> F -> W FAT[last kept] = EOC -> F -> zeros -> F -> discard | old, new, or new + leak |
| Rename | W plant dst -> F (skipped when both records share a sector) -> W src 0xE5 -> F | src, both (twin), or dst |
| Rename over | delete dst (above) -> rename | as above, never neither |
| Mkdir / dir growth | zeroed cluster + EOC -> F -> record / link | |

Measured flushes per operation (host test `TestFlushCountsPerOp`, no discard
/ discard): create 1, append 1, shrink 3/4, truncate-to-0 2/3, rename 2,
delete 2/3, the volume's first mutation of a mount +1, a privileged
`fs.write` replace about 7.

`Fat32ReleaseChain` is the only path that returns a published chain to the
pool; `FreeClusterChain` is only the rollback free for clusters an operation
allocated and never published. A failed flush WARNs and latches the volume's
**frees-inhibited** flag until the next mount: every later release leaks
(WARN) instead of freeing, so an unordered write can never alias two files.
A device with no flush support has no barrier at all: operations proceed in
issue order with one WARN per mount ("no flush support; crash ordering not
guaranteed") and frees are not inhibited.

**Dirty flag and mount-time scan.** Before its first metadata write each
mount clears the FAT[1] clean-shutdown bit (bit 27, both FAT copies) and
flushes; a clean unmount sets it again unless the mount found shared chains
or inhibited frees. `Fat32Probe` on a writable volume whose bit is clear runs
`Fat32ReconcileSharedChains`: an iterative tree walk (depth 32) hashes every
record's first cluster into a 128 KiB bitset, and a second pass (only when
something repeated) groups the exact matches. Exactly two regular-file
records with equal first cluster, size and attributes are a torn rename:
the second-encountered record is retired without freeing, then a flush.
Anything else (3+ owners, mismatched size or attributes, a directory, table
overflow, a walk failure) drops nothing: the chain goes into the volume's
shared table (32 rows; overflow inhibits frees) and is never freed,
truncated or appended, and the mount WARNs "needs fsck" and fires the
(reused) `kStorageDeviceGone` probe. A rename whose source and destination
share a chain but differ is refused. Whether Windows / Linux honour the
clean bit is unverified; only our own remount relies on it.

GAPs: cross-links in the middle of a chain need a per-cluster bitmap (the
scan compares first clusters only); leaked clusters stay allocated until an
fsck pass exists; the scan is O(tree) after every unclean shutdown; a twin
retired at mount can leave the trash index naming the retired record.

## Related Pages

- [VFS](VFS.md)
- [exFAT](exFAT.md) — sibling backend for ≥ 32 GiB volumes.
- [Mount Registry](Mount-Registry.md) — FAT32 is wired into the per-FsType vtable.
- [Storage (NVMe + AHCI)](../drivers/Storage.md)
- [GPT](GPT.md) — partition discovery
