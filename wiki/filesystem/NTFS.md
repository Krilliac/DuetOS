# NTFS

> **Audience:** FS authors
>
> **Execution context:** Kernel — process context, polling-synchronous
> block reads
>
> **Maturity:** Read-only foreign interop + Ownership-gated scoped write
> (T7-04, `kDuetOsVolumeSerial`) — probe + USA fixup + `$I30` B-tree VCN
> descent + multi-run/sparse streaming `$DATA` reads + DuetOS-owned
> create/write/truncate/delete/rename/`$Bitmap`/`$I30`/`$LogFile`
>
> ## Overview
>
> [`kernel/fs/ntfs.{h,cpp}`](../../kernel/fs/ntfs.h) reads foreign NTFS
> partitions strictly read-only for interoperability with Windows-formatted
> media, while [`kernel/fs/ntfs_write.cpp`](../../kernel/fs/ntfs_write.cpp)
> provides ownership-gated scoped writes (**T7-04**) strictly for
> DuetOS-owned writable NTFS volumes (`volume_serial == kDuetOsVolumeSerial`
> paired with a writable block device; foreign NTFS volumes always reject
> mutations with `ErrorCode::PermissionDenied`).

The byte-parsing layer is Rust:
[`kernel/fs/ntfs_rust/`](../../kernel/fs/ntfs_rust/src/lib.rs) is a
**production crate** (no_std), not a scaffold — it owns the
boot-sector probe, the MFT record header decode, the resident
`$FILE_NAME` walk, and the runlist (mapping-pairs) decode, all in
safe slice traversal. The C++ wrapper keeps block
I/O, scratch buffers, the per-volume registry, the attribute-list
walk for `$DATA` / `$INDEX_ROOT`, and the UTF-16 → ASCII glyph
filter.

## What's Implemented

- **Signature probe.** Reads LBA 0, validates the literal `"NTFS    "`
  string at offset 3 and the 0x55AA boot signature at offset 510.
- **Boot-sector record.** Captures bytes-per-sector,
  sectors-per-cluster, MFT LCN, and the signed byte at offset 0x40
  that encodes either clusters-per-MFT-record (positive) or
  log2(bytes-per-record) (negative).
- **Update-sequence-array fixup.** `ApplyUsaFixup` (`ntfs.cpp`)
  applies the full USA fixup to every multi-sector record before
  the bytes are trusted, so reads larger than 512 bytes are safe.
- **$MFT system-record walk.** Walks the system records — `$MFT`,
  `$MFTMirr`, `$LogFile`, `$Volume`, `$AttrDef`, `.` (root dir),
  `$Bitmap`, `$Boot`, `$BadClus`, `$Secure`, `$UpCase`, `$Extend`,
  … — validating the `'FILE'` magic and decoding `$FILE_NAME`.
- **Root- and sub-directory enumeration & B-tree lookup.** `NtfsEnumerateDir` /
  `NtfsFindInDir` (`ntfs.cpp`) walk `$I30` `$INDEX_ROOT` and non-resident
  `$INDEX_ALLOCATION` INDX blocks (up to `kMaxIndexRuns = 64` runs,
  run-straddling block reads, USA fixups, and both resident and non-resident
  `$BITMAP` gating). `NtfsFindInDir` performs O(log n) B-tree VCN sub-node
  descent (capped at `kMaxIndexBTreeDepth = 16`, cycle-guarded, self-VCN
  verified) with a bounded fallback for flat synthetic indexes.
- **File-data reads.** `NtfsResolveData` + `NtfsReadFile`
  (`ntfs.h`) resolve and stream regular-file `$DATA` — resident values, plus
  multi-run and sparse non-resident streams of arbitrary size (up to
  `kMaxDataRuns = 32` runs, zero-filling sparse holes and uninitialized tails
  past `initialized_size`, which may be 0). Compressed and encrypted streams are rejected
  fail-closed.
- **Per-volume registry.** Up to `kMaxVolumes = 8` volumes; look
  up by index via `NtfsVolumeByIndex`.

- **Scoped ownership-gated write path (T7-04, `ntfs_write.cpp`).**
  `NtfsVolumeIsDuetOsOwned` / `NtfsVolumeIsWritable` gate every mutating API;
  foreign partitions remain strictly read-only (`PermissionDenied`), while
  DuetOS-owned volumes (`kDuetOsVolumeSerial`, formatted via
  `NtfsFormatOwnedForTest` / `NtfsCreateOwnedVolumeInRam`) support
  `NtfsCreateFile`, `NtfsWriteFile` (resident inline + automatic promotion to
  multi-run non-resident `$DATA` + past-EOF gap zero-fill), `NtfsTruncateFile`
  (grow, tail cluster release, and shrink-to-resident demotion), `NtfsDeleteFile`,
  `NtfsRename`, `$I30` spill to `$INDEX_ALLOCATION` `INDX` blocks, and bounded
  `$LogFile` `RCRD`/`DLOG` metadata commit entries. Wired into VFS (`g_ntfs_ops`),
  Win32/kernel routing (`FsBackingKind::Ntfs` in `file_route.cpp`), and directory
  snapshots (`dir_snapshot.cpp`), verified by `[ntfs-selftest] PASS`,
  `[fs/route-ntfs-selftest] PASS`, and `tests/host/test_ntfs_write.cpp`.
  Win32 routing has an NTFS arm, but no production code mounts an NTFS
  volume, so only the self-tests reach it.

## Known Limits / Out of Scope

- **Foreign NTFS partitions are strictly read-only.** Writes are refused
  fail-closed unless the volume carries `kDuetOsVolumeSerial` and a writable
  block device.
- **No reparse-point handling** (junction points, symlinks).
- **No alternate data streams** (`file.txt:hidden`).
- **No compressed / encrypted `$DATA` streams** (rejected fail-closed);
  no `$LogFile` crash replay or USN journal; no EFS.
- **Run/index bounds:** `$DATA` decodes up to `kMaxDataRuns = 32` runs,
  `$INDEX_ALLOCATION` decodes up to `kMaxIndexRuns = 64` runs with index
  blocks up to `kMaxIndexBlockSize = 8192` bytes, and non-resident `$BITMAP`
  loads up to `kMaxIndexBitmapBytes = 512` bytes (4096 blocks).

## Capability / Privilege Surface

A volume keeps the block generation it was probed on and every transfer names
it, so after the disk behind the handle was replaced it only returns I/O
errors (see [exFAT](exFAT.md#threading--locking-model)).

No production code mounts an NTFS volume, so only the self-tests reach these
gates. On a mounted volume a foreign one is read-only (`kCapFsRead` to open);
writes on a DuetOS-owned volume additionally require `kCapFsWrite` and pass
`file_route.cpp` canary / persistence / rate guards plus block ownership checks
(`NtfsVolumeIsWritable`).

## Related Pages

- [VFS](VFS.md)
- [Mount Registry](Mount-Registry.md) — NTFS has an `FsType` slot
  with real `lookup` ops registered (`g_ntfs_ops` → `NtfsLookup`).
  `VfsResolve` on an NTFS mount surfaces an `Ntfs`-tagged `VfsNode`
  (mount block_handle + MFT reference + size/is-dir snapshot); the
  shell read path streams it via `NtfsReadMftRecord` →
  `NtfsResolveData` → `NtfsReadFile`. Multi-component paths
  (`/sub/file`) are walked one directory record at a time via
  `NtfsFindInDir` over each record's resident `$I30` index
  (root MFT record 5 → component → descend into the child record →
  repeat); verified by the `[ntfs-selftest]` "VFS resolve
  (single + multi-component) verified" boot gate. Large
  (`$INDEX_ALLOCATION`-spilled) directories are walked at every
  level since 2026-06-10 — see Known Limits for the linear-scan
  boundary.
- [Storage (NVMe + AHCI)](../drivers/Storage.md)
- [GPT](GPT.md)
- [DuetFS](DuetFS.md) — the native FS NTFS-typed partitions
  contrast with.
