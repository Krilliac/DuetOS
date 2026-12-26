# ext4

> **Audience:** FS authors
>
> **Execution context:** Kernel — process context
>
> **Maturity:** Read-only for foreign ext2/3/4 media; ownership-gated scoped
> write for DuetOS-owned volumes; 32-bit/64-bit multi-block GDT, block-straddling
> inodes, extent trees (depth 0..16, unwritten-extent zero-fill), classic
> direct/indirect block maps, 3-level htree directories, and read-only symlinks

## Overview

`kernel/fs/ext4.{h,cpp}` reads ext2/ext3/ext4 partitions for
interoperability with Linux-formatted media and provides ownership-gated
scoped write (`Ext4CreateFile`, `Ext4WriteFile`, `Ext4Mkdir`,
`Ext4TruncateFile`) strictly for DuetOS-owned volumes (`kDuetosExt4UuidPrefix`
or `DUET`/`EXT4RW` volume label, writable device, journal-free 32-bit GDT,
clean superblock). Foreign ext2/3/4 media remain strictly read-only
(`ErrorCode::PermissionDenied` with zero block writes). Read paths are live for
single- and multi-block 32-bit/64-bit group descriptor tables,
block-straddling inode reads, extent-tree reads (depth 0..`kMaxExtentDepth`
with strictly decreasing depth and unwritten-extent zero-fill), classic
direct + single/double/triple indirect block maps, linear and htree
(`EXT4_INDEX_FL`) directory lookups, and fast/slow symlink target reads.

The byte-parsing layer is Rust: `kernel/fs/ext4_rust/` is a
**production crate** (no_std) that owns the superblock probe, the
group-descriptor decoder, the inode-record decoder, the
extent-header decoder, `dx_root`/`dx_node`/`dx_entry` htree decoders, and
the `linux_dirent` walker. The C++ wrapper in `ext4.cpp` delegates byte
decoding to the crate and keeps block I/O, scratch management, the
per-volume registry, and logging.

## Extent Tree

ext4 stores file block lists as a tree of extent nodes. The current
walker:

- Iterates every leaf-extent block at depth 0 via `ProcessLeafExtents`.
- Iterative DFS through interior index nodes at depth > 0 via
  `WalkExtentIndexTree`, capped at 64 node visits to bound a corrupt
  or hostile tree (no parent pointer in the on-disk format means
  cycle detection has to be a visit cap).
- Reads each interior node into a dedicated scratch buffer (separate
  from the leaf-block scratch) so a leaf walk dispatched mid-traversal
  doesn't clobber the node still being iterated.

## Root Directory Walk

The root-dir walk iterates every leaf-extent block, decoding
`ext4_dir_entry_2` records. Names match against the path component
linearly. The probe prints the names and the volume label through
`arch::SerialWriteUntrusted`: ext4 allows any byte but NUL and `/` in a
name, and the boot log must not take lines or terminal escapes from a
disk. The stored names keep their bytes.

## Inode Reading & Directory Lookup

Inode-table read paths support both 32-byte classic and 64-byte
`EXT4_FEATURE_INCOMPAT_64BIT` group descriptors across single- and
multi-block GDTs, and stitch inode records that straddle a block boundary.
Both extent-mapped (`EXT4_EXTENTS_FL`) and classic ext2/3 direct +
single/double/triple indirect block maps are supported for files and
directories. `Ext4FindInDir` descends htree (`EXT4_INDEX_FL`) `dx_root` /
`dx_node` trees (Legacy, Half-MD4, and TEA hashes, signed and unsigned
variants, up to `indirect_levels <= 2`) with a bounded linear fallback, and
`Ext4FindInRoot` falls back to `Ext4FindInDir` past the 32-entry probe
snapshot. `Ext4ListDir` enumerates every live entry of any directory
(linear or htree; "." and ".." skipped) for the directory-snapshot service
(`opendir` / `getdents` / `FindFirstFile`), with type and size taken from
each child inode. `Ext4ReadSymlink` reads inline fast symlinks (`<= 60`
bytes) and block-backed slow symlinks strictly read-only.

Block mapping is three-way (`MapResult`: Mapped / Hole / Error). A hole
(no covering extent or pointer, or an unwritten extent) reads as zeroes; a
block map that cannot be read — a failed extent-index-node or indirect-block
read, a malformed node, an out-of-range block — fails `Ext4ReadFile`,
`Ext4FindInDir` and `Ext4ListDir` with `IoError` and makes the write paths
roll back, instead of being zero-filled as if it were a hole.

## Known Limits / Out of Scope

- **Extent-tree depth cap (`kMaxExtentDepth = 16`).** `MapLogicalBlock`
  enforces strictly decreasing node depth on every descent step and zeroes
  unwritten (`ee_len > 32768`) preallocated extents instead of exposing
  uninitialized disk blocks.
- **Scoped write gate.** Foreign ext4 volumes and volumes carrying
  `HAS_JOURNAL`, `INCOMPAT_64BIT`, unsupported `RO_COMPAT` flags, or dirty
  `s_state` stay strictly read-only per `wiki/security/Hardware-Safety.md`.
  So does a volume whose group layout a writer could not walk in bounded
  time: `ValidateExt4GroupGeometry` (`ext4_bounds.h`) requires
  `blocks_per_group` between 256 and `8 * block_size`, `inodes_per_group`
  at most `8 * block_size`, and a block count the device holds.
  Writable DuetOS-owned volumes support up to 4 inline depth-0 extents per
  inode (`eh_max = 4`).
- **No journal replay.** A power-cycled ext4 partition with an unclean
  journal will read the pre-replay state — fine for clean/unmounted
  images, not for dirty crash-recovery replay.
- **Directory names of 128+ bytes are not listed.** `Ext4DirEntry::name`
  holds 127 bytes, so `Ext4ListDir` skips longer names (`// GAP:` in
  `ext4.h`). The listing walk is bounded at 4096 directory blocks and
  reports `Overflow` past it; create and mkdir refuse such a directory.
- **No VFS-level symlink traversal.** `Ext4ReadSymlink` decodes symlink
  targets safely; automatic multi-hop VFS symlink following remains
  unwired.

## Capability / Privilege Surface

A volume keeps the block generation it was probed on and every transfer names
it, so after the disk behind the handle was replaced it only returns I/O
errors (see [exFAT](exFAT.md#threading--locking-model)).

Write functions are driver-level and used only by self-tests and host
tests; every ABI sees these volumes read-only, and nothing outside the
boot self-tests mounts one.
See [FAT32](FAT32.md#capability--privilege-surface) for the gate locations.

## Related Pages

- [VFS](VFS.md)
- [Mount Registry](Mount-Registry.md) — ext4 has an `FsType` slot
  with real `lookup` ops registered (`g_ext4_ops` → `Ext4Lookup`).
  `VfsResolve` on an ext4 mount surfaces an `Ext4`-tagged `VfsNode`
  (mount block_handle + inode number + size/is-dir snapshot); the
  shell read path streams it via `Ext4ReadInode` → `Ext4ReadFile`.
  Multi-component paths (`/sub/file`) are walked one directory at a
  time via `Ext4FindInDir` across both linear and htree (`EXT4_INDEX_FL`)
  directories; verified by the `[ext4-selftest]` boot gate and
  `tests/host/test_ext4_write_htree.cpp`. Symlinks are not followed at VFS level.
- [Storage (NVMe + AHCI)](../drivers/Storage.md)
- [GPT](GPT.md)
