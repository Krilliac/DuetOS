# ext4

> **Audience:** FS authors
>
> **Execution context:** Kernel — process context
>
> **Maturity:** Read-only; 32-bit/64-bit multi-block GDT, block-straddling
> inodes, extent trees (depth 0..16, unwritten-extent zero-fill), classic
> direct/indirect block maps, htree directories, and read-only symlinks

## Overview

`kernel/fs/ext4.{h,cpp}` reads ext2/ext3/ext4 partitions for
interoperability with Linux-formatted media. Read paths are live for
single- and multi-block 32-bit/64-bit group descriptor tables,
block-straddling inode reads, extent-tree reads (depth 0..`kMaxExtentDepth`
with strictly decreasing depth and unwritten-extent zero-fill), classic
direct + single/double/triple indirect block maps, linear and htree
(`EXT4_INDEX_FL`) directory lookups, and fast/slow symlink target reads.

The byte-parsing layer is Rust: `kernel/fs/ext4_rust/` is a
**production crate** (no_std) that owns the superblock probe, the
group-descriptor decoder, the inode-record decoder, the
extent-header decoder, and the `linux_dirent` walker. The C++
wrapper in `ext4.cpp` delegates the byte parsing to the crate and
keeps block I/O, scratch management, the per-volume registry, and
logging.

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
linearly.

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
snapshot. `Ext4ReadSymlink` reads inline fast symlinks (`<= 60` bytes) and
block-backed slow symlinks strictly read-only.

## Known Limits / Out of Scope

- **Extent-tree depth cap (`kMaxExtentDepth = 16`).** `MapLogicalBlock`
  enforces strictly decreasing node depth on every descent step and zeroes
  unwritten (`ee_len > 32768`) preallocated extents instead of exposing
  uninitialized disk blocks.
- **No write path.** ext4 stays strictly read-only per
  `wiki/security/Hardware-Safety.md`.
- **No journal replay.** A power-cycled ext4 partition with an unclean
  journal will read the pre-replay state — fine for clean/unmounted
  images, not for dirty crash-recovery replay.
- **No VFS-level symlink traversal.** `Ext4ReadSymlink` decodes symlink
  targets safely; automatic multi-hop VFS symlink following remains
  unwired.

## Capability / Privilege Surface

ext4 is read-only; reads are gated by `kCapFsRead`, enforced in the
syscall layer (see [FAT32](FAT32.md#capability--privilege-surface)
for the gate locations). There is no write surface to gate.

## Related Pages

- [VFS](VFS.md)
- [Mount Registry](Mount-Registry.md) — ext4 has an `FsType` slot
  with real `lookup` ops registered (`g_ext4_ops` → `Ext4Lookup`).
  `VfsResolve` on an ext4 mount surfaces an `Ext4`-tagged `VfsNode`
  (mount block_handle + inode number + size/is-dir snapshot); the
  shell read path streams it via `Ext4ReadInode` → `Ext4ReadFile`.
  Multi-component paths (`/sub/file`) are walked one directory at a
  time via `Ext4FindInDir` (root inode → component → descend into
  the child inode → repeat); verified by the `[ext4-selftest]`
  "VFS resolve (single + multi-component) verified" boot gate.
  htree (hashed) directories and symlinks are not followed.
- [Storage (NVMe + AHCI)](../drivers/Storage.md)
- [GPT](GPT.md)
