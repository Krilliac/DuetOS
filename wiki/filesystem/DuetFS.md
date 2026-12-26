# DuetFS

> **Audience:** FS authors, kernel hackers, anyone touching the C++ ↔ Rust FFI boundary.
>
> **Execution context:** Kernel — process context.
>
> **Maturity:** v9 — per-block CRCs, symlinks, hard links, journal,
> AES-XTS encryption, LZ4 compression, snapshots, xattrs, DuetOS superblock owner GUID,
> POSIX permission bits per node.

## Overview

DuetFS is the project's **native filesystem**, written in Rust as the
first Rust subsystem in the kernel. The on-disk format is at
**version 9** (`format::VERSION`). The crate ships:

- mkfs (format an empty image)
- create / unlink (files + directories)
- read / write (journaled CoW with auto-grow across 8 inline + up to 510 indirect extents via `DEXT` blocks = 518 extents/file)
- **separate named dirent table + multi-block directories** (`DDIR` blocks, 56 × 72-byte named slots/block across inline + indirect directory extents = up to 29,008 entries/dir; decouples hard-link names from `Node::name`, supports POSIX `rename` / `duetfs_rename`, and transparently CoW-migrates legacy `[u32]` dir blocks on mutation)
- truncate (grow + shrink; shrink frees full tail blocks and zeroes retained stale ranges)
- **symbolic links** (`create_symlink` / `readlink`, target stored inline up to 1 KiB)
- **auto-symlink resolution** in `lookup_path` (POSIX-`lstat`-style — intermediate links followed transparently, final left as-is for `readlink`); `duetfs_lookup_follow` is the POSIX-`stat`-style variant that also resolves the final component. Cycle detection caps the chain at `MAX_SYMLINK_HOPS = 8` and surfaces `kStatusSymlinkLoop`.
- **hard links** (`link`, with `link_count` refcount on every node; unlink decrements, only frees on 0)
- **fsck** with per-block CRC verification, link_count drift detection, repair
- **read-time CRC verification** for file, symlink-target, directory, and xattr data blocks
- **per-block CRC table** at LBA 2 (one CRC32 per FS block; mismatch counted by fsck and checked on data reads)
- **superblock CRC32** (corruption detection; mismatch fails open with `kStatusCorrupt`)
- **journal** (v5) — write-ahead block journal with replay (`journal.rs`)
- **AES-XTS-256 encryption + Argon2id KDF** (v6) — whole-volume, SB plaintext (`crypto.rs`)
- **snapshots** (v7) — single frozen-metadata slot with allocator pinning (`snapshot.rs`)
- **xattrs** (v8) — one xattr block per node (`xattr.rs`)
- **POSIX permission bits** (2026-12-13, still v9) — `Node::mode_word` stores `mode & 0o7777` per file / directory; see "POSIX permission bits" below
- **DuetOS superblock owner GUID** (v9) — `owner_guid: [u8; 16]` stamped with `DUETOS_OWNER_GUID` (matching `gpt::kDuetFsTypeGuid`) by `mkfs` and enforced on every `Fs::open` / `duetfs_probe` / `ProbeBlockHandle`, plus `BlockOwnedRegionAdd` on disk-backed mount
- **LZ4 compression** primitives (`compress.rs`)
- mounted at `/duetfs` from boot via `DuetFsBoot`
- **on-disk auto-mount**: every kernel block-device handle holding a valid
  superblock is mounted at `/disks/duetfs<N>`; the probe runs on every boot,
  QEMU included (partition-view handles and devices smaller than 23 blocks are
  skipped)
- routed through the standard VFS (`VfsResolve("/duetfs/...")` returns a `VfsNode` with `backend == VfsBackend::DuetFs`)

**Live-path vs. dormant.** Every mount, including `/duetfs` and the
on-disk volumes, writes file data, directories and nodes as journaled
copy-on-write. Only encryption, LZ4 compression, snapshots and xattrs
are dormant: they have FFI entry points and self-tests but no live
caller.

Multi-block CRC tables (up to 32 blocks / 128 MiB), single-level
indirect extent blocks (`DEXT`) and multi-block named dirent tables
(`DDIR`) have all landed. A B-tree directory index remains optional
future work if workloads exceed linear multi-block scan latency.

The lineage is **clean-room from RedoxFS** ([redox-os/redoxfs](https://github.com/redox-os/redoxfs),
MIT). DuetFS stores named dirent blocks (`DDIR`) across inline and indirect
directory extents (up to 29,008 entries/dir) with transparent read/upgrade
compatibility for legacy flat `[u32]` child-id arrays. (DuetFS does ship
AES-XTS encryption as of v6, though it is not yet active on the live mount
path.)

## Files

- `kernel/fs/duetfs/` — Rust crate (no_std, panic=abort)
  - `Cargo.toml` — manifest; workspace-owned release profile is panic=abort, lto=thin.
  - `src/lib.rs` — module wiring + re-exports.
  - `src/format.rs` — on-disk types: `Superblock`, `Node`, kind tags, layout constants.
  - `src/block_dev.rs` — `BlockDevice` trait + `MemoryBlockDevice` (FFI-borrowing) + `ExternBlockDevice` (callback-driven).
  - `src/alloc_bitmap.rs` — free-block bitmap allocator (1 block, 1 bit per FS block, first-fit).
  - `src/fs.rs` — `Fs<'d, D>` open / sync + node-table I/O + block alloc/free.
  - `src/ops.rs` — `lookup_path / read_at / write_at / create_file / create_dir / unlink / truncate`.
  - `src/ops_dir.rs` — directory + extent helpers (`find_in_dir / dir_add_child / dir_remove_child / grow_file`).
  - `src/path.rs` — path iterator (same shape as `kernel/fs/vfs.h`).
  - `src/mkfs.rs` — formats an empty image with a root dir.
  - `src/mount_cache.rs` — mount state and a few metadata blocks kept between FFI calls.
  - `src/ffi.rs` — C ABI surface (`duetfs_probe / duetfs_mkfs / duetfs_lookup / duetfs_lookup_follow / duetfs_read_file / duetfs_readdir / duetfs_write_at / duetfs_write_at_no_hole / duetfs_write_in_place / duetfs_node_size / duetfs_create_path / duetfs_unlink_path / duetfs_truncate`).
  - `include/duetfs.h` — hand-written C header (mirrored against `ffi.rs`).
- `kernel/fs/duetfs.{h,cpp}` — kernel-side adapter, `DuetFsBoot`, `DuetFsSelfTest`.
- `kernel/fs/duetfs_block_dev.cpp` — `Device` builder helpers (memory + block-handle backed).
- `kernel/fs/duetfs_rust_panic.cpp` — aggregate Rust → C++ panic / allocator bridge.
- `kernel/rust/` — aggregate Rust staticlib link unit that depends on DuetFS and other Rust subsystem rlibs.
- `Cargo.toml` — workspace root; owns shared Rust profiles for kernel-linked crates.
- `Cargo.lock` — tracked Rust dependency lockfile; CMake cargo builds use `--locked`.
- `.cargo/config.toml` — workspace cargo defaults for `x86_64-unknown-none` + `build-std`.
- `cmake/DuetOSRust.cmake` — shared CMake helper used by the aggregate Rust staticlib.
- `rust-toolchain.toml` — pinned nightly (rust-src + x86_64-unknown-none target).

## On-disk format (v9)

The CRC table is `C = ceil(total_blocks / 1024)` blocks, 1 to 32, and
every later region moves with it: node table at block `2 + C`, journal
at `6 + C` (8 blocks), snapshot slot at `14 + C` (`6 + C` blocks), then
data at `20 + 2C`. The block numbers and region sizes listed below are
the layout for images up to 1024 blocks (`C = 1`).

All multi-byte integers are little-endian. Magic = `"DuetFS01"`,
version = 9. The fixed-region layout has grown a journal (v5), a
snapshot slot (v7), per-node xattr storage (v8), and a DuetOS owner
GUID (v9) since v3:

```
Block 0          Superblock {
                   magic              u64  = "DuetFS01" (0x3130534674657544)
                   version            u32  = 9
                   block_size         u32  = 4096
                   total_blocks       u32
                   node_count         u32  = 64
                   root_node          u32  = 0
                   bitmap_lba         u32  = 1
                   crc_table_lba      u32  = 2
                   crc_table_blocks   u32  = 1
                   node_table_lba     u32  = 3
                   node_table_blocks  u32  = 4
                   data_lba           u32  = 22
                   free_blocks        u32  (accounting; rederivable)
                   sb_crc32           u32  (CRC32 over SB with this field zeroed)
                   journal_lba        u32  = 7   (v5)
                   journal_blocks     u32  = 8
                   encrypted          u32  (ENCRYPTED_NO | ENCRYPTED_AES_XTS_256) (v6)
                   kdf_m_cost_kib/t/p u32  × 3  (Argon2id params)
                   kdf_salt[16]       u8
                   snapshot_lba       u32  = 15  (v7)
                   snapshot_blocks    u32  = 7
                   snapshot_present   u32
                   snapshot_reserved  u32
                   snapshot_timestamp_ns u64
                   owner_guid[16]     u8   = DUETOS_OWNER_GUID (v9; matches gpt::kDuetFsTypeGuid)
                 }

Block 1          Free-block bitmap (1 bit per FS block, LSB-first
                 within each byte; bit set = block in use).

Block 2          Per-block CRC table. 1024 × u32 little-endian
                 entries, indexed by FS block LBA. Updated in
                 lockstep with every block write; verified at
                 fsck time. Entry [CRC_TABLE_LBA] is 0 (sentinel).
                 One block covers 1024 FS blocks; larger images use
                 up to 32 blocks (128 MiB).

Block 3..=6      Node table — fixed 256 B entries, 16 nodes/block,
                 64 nodes total.
                 Node {
                   kind            u32  (0=unused, 1=file, 2=dir, 3=symlink)
                   size_bytes      u32  (file/symlink: byte length; dir: dirent-table size)
                   extent_count    u32  (inline extents, 0..=8)
                   child_count     u32  (dirs only)
                   name_len        u32
                   parent_id       u32
                   link_count      u32  (hard-link refcount; 1 at create)
                   mode_word       u32  (0 = no stored mode; else 0x80000000 | mode & 0o7777)
                   name[64]
                   extents[8]      8 × {block u32, blocks u32}  = 64 B
                   xattr_extent    {block u32, blocks u32}  (v8; blocks==0 = none)
                   indirect_extent_block u32  (offset 168; `DEXT` block, 0 = none)
                   pad[...]
                 }

Block 7..=14     Journal region (v5) — write-ahead block journal,
                 up to 7 ops per commit; replayed on open.
Block 15..=21    Snapshot slot (v7) — frozen metadata copy when
                 snapshot_present == YES; pinned by the allocator.
Block 22..       Data blocks. Files: up to 8 inline extents, then
                 up to 510 more through the `DEXT` block. Symlinks:
                 target string in the first extent's first block
                 (NUL-padded). Dirs: `DDIR` blocks, each a 16-byte
                 header plus 56 named slots of 72 bytes. A packed
                 u32 child-ID array is the legacy form, migrated on
                 the first mutation.
                 Each node may own one xattr block (4 KiB) holding
                 a stream of (name_len:u16, value_len:u16, name,
                 value) records terminated by name_len == 0.
```

### POSIX permission bits

Owner decision 2026-12-13: DuetFS stores modes, so `chmod +x`,
`install -m755` and pip script installs work on it and `stat` reports
the stored mode. The mode lives in the node's formerly reserved u32 at
offset 28 (`Node::mode_word`), which every writer had always left 0, so
there is **no format-version bump**:

- `mode_word == 0` means no mode was ever stored; `Node::mode()` then
  answers the kind's default (0644 file, 0755 directory, 0777 symlink),
  exactly what `stat` reported before. Every older v9 image reads this way
  with no conversion, and an older reader simply ignores the word.
- Otherwise the word is `NODE_MODE_STORED (0x80000000) | (mode & 0o7777)`:
  permission bits plus setuid, setgid and sticky. A stored 0 is a real 0,
  not the default. File-type bits are never stored; `kind` owns them.
- Node validation (`node_semantics_are_valid`) refuses a word with bits
  outside STORED | 0o7777, perm bits without STORED, a stored mode on a
  symlink (Linux has no symlink modes) and a non-zero word on an unused node.
- Writes: `Fs::create_with_mode` puts the mode in the node before the
  dirent publishes it (the node is never visible with another mode);
  `Fs::set_mode` is one journaled `write_node`; it refuses symlinks,
  unused nodes, stray bits and read-only devices. Hard links share the node
  and so the mode; rename moves the name, not the node; snapshots copy the
  node table, so restore brings the old mode back.
- The bits are **metadata only**. Nothing in DuetOS enforces them; authority
  stays capability-based (`kCapFsRead` / `kCapFsWrite`), per
  [Subsystem Isolation](../kernel/Subsystem-Isolation.md).
- Consumers: the Linux ABI (`chmod` family, `stat` / `fstat` / `statx`,
  create modes of `open(O_CREAT)`, `mkdir`, `mknod`; see
  [Linux ABI](../subsystems/Linux-ABI.md)) and the Win32 attribute query
  (`FILE_ATTRIBUTE_READONLY` for a regular file without owner-write).
- Reads cost no extra volume open: `duetfs_lookup` / `duetfs_lookup_follow`
  return the mode in `LookupResult`, the VFS resolver keeps it in
  `VfsNode::duetfs_mode` (`duetfs_mode_known`), and a path `stat` reads it
  from there, so it is one `Fs::open` (superblock, journal check, bitmap,
  CRC table), as before modes. `duetfs_node_mode` is asked only where no
  lookup carried the mode: `fstat` (by node id), a subtree-jailed walk that
  ends on a file (readdir carries no mode), and a copied jail root.
  `mode_tests.rs` counts `Fs::open` per stat (2 with lookup + node_mode,
  1 now).
- fchmod by node id is `DuetFsSetModeTracked`: the generation check and
  `duetfs_set_mode` run under the lock every node retirement takes, so the
  id cannot be retired and reused between them.
- No owner is stored: `chown` keeps the "uid / gid 0 or -1 only" rule.
- fsck needs no change: it never read the word, and the node validation
  above is the only consumer of its shape. Host proof: `src/mode_tests.rs`
  (defaults on an untouched image, set / remount / read back, create with
  mode, refusals, malformed words, rename / hard link / snapshot, FFI).

### CRC32

The superblock carries a CRC32 (zlib / IEEE 802.3 polynomial `0xEDB88320`)
computed over the SB itself with the `sb_crc32` field zeroed. mkfs and
fsck-with-repair both write a fresh CRC; `Fs::open` rejects with
`kStatusCorrupt` on mismatch. CRC matches `kernel/util/crc32.h` so a
host-side image dumper can verify cross-language. `src/crc32.rs` computes it
eight bytes per step (slicing-by-8): 0.42 ms per MiB on a Ryzen 7 255 at the
crate's `opt-level = "z"`, against 1.80 ms for the byte-at-a-time loop.

Per-block CRCs live in the CRC table that starts at LBA 2. File,
symlink-target, directory child-list, and xattr reads recompute the block CRC and
return `kStatusCorrupt` on mismatch before exposing bytes to callers. fsck
still uses raw block reads so it can report and repair corruption rather than
being blocked by the first mismatch.

### fsck

`duetfs_fsck(dev, repair, &report)` walks the tree reachable from
the root for orphan detection, scans every live node to keep repair
conservative, recomputes the should-be bitmap, and diffs against
the on-disk bitmap. Returns counts:

```
struct FsckReport {
    u32 leaked_blocks;     // marked-used in bitmap, not reachable
    u32 missing_blocks;    // reachable, not marked-used
    u32 orphan_nodes;      // unreachable node or parent_id chain cycle / invalid parent
    u32 bad_extents;       // extent with block out of valid range
    u32 repaired;          // 1 if bitmap was rewritten
    u32 sb_crc_mismatch;   // 1 if on-disk SB CRC differed
    u32 block_crc_mismatch;// stored per-block CRC != recomputed CRC
    u32 link_count_mismatch;// link_count != count derived from dir entries
};
```

With `repair = 1`, fsck rewrites the bitmap to match the recomputed
should-be bitmap, sets each named node's `link_count` to the number of
dirents naming it (it lowers a count only when the dirent walk read every
directory block and slot, with `bad_extents == 0`; otherwise it only
raises), and rewrites the SB with a fresh `free_blocks` count
and CRC. Orphan nodes and `parent_id` cycles are reported but not
automatically recycled yet; until node clearing is journaled, repair
keeps their extents pinned instead of risking reuse behind a live
node-table entry.

### Crash ordering and read-only mounts

A journal transaction carries at most 7 blocks. A dirent update and the
inode it names share one transaction where they can, and the operations
that touch two directories order their transactions so every commit
boundary stays safe:

- **`link_count` equals the names.** A directory commit carries up to two
  node records in its own transaction (`NodeFold`, `fs.rs`): `link`
  commits the new dirent and the raised `link_count` together; `unlink`
  of a name whose inode keeps another one commits the removal and the
  lowered count together; a same-directory `rename` over a multiply-linked
  inode lowers that inode's count in the directory commit. A
  cross-directory `rename` is two transactions, each carrying the source
  node: the new dirent with the raised count (plus a replaced inode's
  lowered count when it keeps another name), then the old dirent's removal
  with the restored count and the `parent_id` update. A power loss or an
  I/O error at any point leaves every named node's `link_count` equal to
  its dirents (a crash between the two rename transactions leaves the
  source with both names and a count of two). A folded commit that is
  updated in place is kept small enough for the journal (data blocks plus
  folded nodes at most 3; otherwise it takes the CoW path, which can
  pre-commit high CRC blocks). The inode losing its last name (an
  `unlink`, or a `rename` replacing it) is freed after the directory
  commit, so a crash in between leaves an unnamed node (a leak fsck
  reports), never a name without its inode.
- **A rename's error path re-reads before undoing.** A dirent update can
  return an error after its journal transaction committed. If a
  cross-directory `rename`'s old-name removal reports an error, the old
  name is re-read (`settled_dirent_target`): gone means the move is
  finished; still naming the source means the new name is taken back,
  with the source's original count (and a replaced inode's) in that same
  transaction; unknown (a pending transaction or a failed read) keeps both
  names under the raised count. `create_*` rolls a new node back only when
  the journal is clear and its name is known not to point at it.
- **A node gives up its block only once it is known unused.** `write_node`
  can fail after its transaction committed, so `create_*` frees the new
  node's block after a failed node write only when the journal is clear
  and the node re-reads as unused. A rollback clears the node first and
  frees the block only after that write succeeded. Otherwise the node
  keeps the block (a leak), and no node ever owns a block the bitmap
  calls free.
- **A failed re-sync stops metadata writes.** After a failed commit
  (`write_node` included) the `Fs` replays a committed transaction and
  reloads its in-memory CRC table (and bitmap) from disk. If that replay
  or reload fails, the in-memory copies may still hold the failed
  transaction's CRCs or frees, so `Fs::meta_stale` is set and every later
  metadata write (node writes, commits, block allocation and frees, data
  block writes, `sync`) refuses with `kStatusIo` until the next mount.
  A state with `meta_stale` set is never kept between calls (see *Kept mount
  state* below), so this lasts one call: the next one mounts from the device.
- **A pending committed transaction blocks new ones.** `journal::apply`
  reads the descriptor first and refuses (`kStatusIo`) while a COMMITTED
  transaction is still pending (an earlier apply failed after its commit
  and the replay attempt failed too). Staging new payloads would destroy
  the only copy of that transaction's unwritten targets; the next mount
  replays it with fresh in-memory state.
- **Nodes are complete before they are named.** `create_symlink` writes
  the target block and size before the node and the dirent commit, so a
  crash or I/O error never publishes an empty symlink.
- **Read-only devices never read a half-applied transaction.** A
  read-only device cannot replay the journal. Every FFI call wraps its
  device in `journal::ReplayView`, which on a read-only device overlays a
  committed-but-unapplied transaction (validated exactly as replay
  validates it) so reads see the post-replay volume; the descriptor stays
  COMMITTED for the next read-write mount. `Fs::open` on a read-only
  device refuses the mount (`kStatusCorrupt`) when a committed
  transaction is not visible at its targets, so a bare device or a view
  that could not load its overlay fails closed. Like a read-write mount,
  it also refuses (`kStatusCorrupt`) a COMMITTED descriptor that fails
  its CRC or its target checks; before this change a read-only mount
  ignored the descriptor. `duetfs_probe` reads only the superblock and
  skips the overlay (no journal reads, no allocation).

`src/crash_order_tests.rs` rebuilds the image at every crash point of
`link`, three cross-directory `rename` shapes and `create_symlink`, runs
`link`, `rename`, `create_file` and `create_symlink` under every transient
write-fault window (up to 16 consecutive failed writes, dropped or
landed) and under one failed write followed by read faults (one failed
read, or every read, after skipping up to 24), checking that counts cover
names, that every node named before the operation is still named, and
that no node owns a free or shared block. It also covers the read-only
cases, the fsck rule above, and the stale-metadata refusal; the boot self-test checks the read-only view
of an injected committed transaction.

`tests/fuzz/fuzz_duetfs.cpp` fuzzes the C ABI: damaged fields with repaired
checksums, power cuts after N writes, and a kernel heap that runs dry, on five
prepared volumes. A volume that was only interrupted, never damaged (including
in the middle of a snapshot create, a restore or an fsck repair), must open
with no shared block and no block in use marked free.

**Known limits (v9):**

- 518 extents per file (8 inline + 510 through one `DEXT` block). A file that
  needs more fails with `kStatusNoSpaceExtents`.
- Maximum image size: 128 MiB.
- 64 nodes per volume, root included. The format allows 29,008 names in a
  directory, but with 64 nodes only hard links can go past 63.
- Per-block CRCs are verified on file, symlink-target, directory, and xattr
  reads; node-table / bitmap metadata verification remains fsck-led so repair
  can still inspect damaged metadata.
- **Encryption / compression / snapshots / xattrs are dormant on the live
  path.** Their FFI exists and passes self-test, but no mount uses it. File
  data, directories and nodes are written as journaled copy-on-write; live
  volumes are unencrypted and uncompressed.

## Boot integration

`DuetFsBoot()` runs after the cross-mount VfsResolve self-test. It:

1. Builds a `Device` over a 256 KiB `.bss` buffer (`g_boot_image`).
2. Calls `duetfs_mkfs` to format it (kStatusOk required).
3. Seeds `/etc`, `/bin`, `/system`, `/tmp`, `/etc/version` =
   `"DuetFS v9 (kernel boot)\n"` and `/etc/root_mode` = `"duetfs\n"`.
4. Registers the volume in the VFS mount table at `/duetfs` with `FsType::DuetFs` and `block_handle = 0xFFFFFFFFu` (the boot-handle sentinel).
5. **Walks every kernel block-device handle** (partition-view handles and
   devices smaller than `kMinDiskBlocks = 23` are skipped). Each handle that
   holds a valid DuetFS superblock is mounted at `/disks/duetfs<N>`. Devices
   that don't probe as DuetFS are left alone — auto-mkfs of a real disk is too
   destructive to do silently. The probe runs on every boot, QEMU included.

The `root=duetfs` boot token pivots the global root to a DuetFS volume
after this step.

After boot, every `VfsResolve("/duetfs/<path>")` call dispatches
through `mount.cpp`'s `DuetFsLookup`, which builds a fresh `Device`
from the stored `block_handle` and the mount's pinned generation via
`DeviceForMountHandleForGeneration`, calls
`duetfs_lookup`, and returns a `VfsNode` with `backend ==
VfsBackend::DuetFs` populated.

## C ↔ Rust FFI

The contract is hand-mirrored across two files. Bindgen / cbindgen
are forbidden — the C++ side reads `include/duetfs.h`; the Rust
side reads `src/ffi.rs`.

| Function | Purpose |
|---|---|
| `duetfs_forget_mounts()` | Drop the mount state kept between calls, for every device. For code that wrote something else over a block device. |
| `duetfs_probe(dev)` | Return 1 if the device holds a valid v9 superblock (`Fs::open` requires `version == VERSION`, valid `sb_crc32`, and `owner_guid == DUETOS_OWNER_GUID`). |
| `duetfs_mkfs(dev)` | Format the device. Wipes superblock + bitmap + node table; creates the root dir. |
| `duetfs_lookup(dev, path, path_max, out)` | Resolve a path; fill `LookupResult{kind, node_id, size_bytes, child_count, mode}` (20 bytes; `mode` is `Node::mode()`, 0 on a miss). |
| `duetfs_read_file(dev, node_id, off, dst, dst_max, out_copied)` | Copy file bytes into `dst`. |
| `duetfs_readdir(dev, dir_node_id, start_index, out, out_max, out_count)` | Page a directory's children into `DirEntry[]{node_id, kind, size_bytes, name_len, name}`. Advance `start_index` by `out_count` until it returns 0. Every call reads and checks the whole directory before it returns a page (each node at most once per call), so callers take large pages: the directory snapshot, the confined path lookup and the shell's `ls` and `find` ask for `kReaddirMaxEntries` (1024, the most one call returns), the file manager and the drive index of the search make one call per folder (64 and 256 entries). `DirPage` (`kernel/fs/duetfs_dir_page.h`) is the heap buffer for it; it takes a smaller page when the heap has no block for a full one, so that a lookup does not report an existing file as missing. Two equal names make the directory corrupt; the check (`count_duplicate_dirent_names`) reads each block at most `NAME_MAX / 8` more times, also when many names share a CRC32. |
| `duetfs_write_at(dev, node_id, off, src, src_max, out_written)` | Write bytes; auto-grow file if needed. |
| `duetfs_write_at_no_hole(dev, node_id, off, src, src_max, out_written)` | Like `duetfs_write_at`, but checks `off <= node.size_bytes` under the same metadata lock hold and returns `kStatusInvalid` without modifying the file if `off` lies past live EOF (Win32 `SYS_FILE_WRITE_AT` positional write). |
| `duetfs_write_in_place(dev, node_id, off, src, src_max, out_written)` | Like `duetfs_write_at`, but never extends past live `node.size_bytes` (`*out_written` reports the short count, 0 at/after EOF), checked under the same metadata lock hold (Linux page-cache writeback). |
| `duetfs_node_size(dev, node_id, out_size_bytes)` | Return the live logical `size_bytes` of `node_id` (`kStatusNotFound` for an unused node). |
| `duetfs_create_path(dev, path, path_max, kind, out_node_id)` | Create a file or directory. Parent must exist. |
| `duetfs_create_path_mode(dev, path, path_max, kind, mode, out_node_id)` | As `duetfs_create_path`, the node carrying `mode` (0..=0o7777) from the start. |
| `duetfs_node_mode(dev, node_id, out_mode)` | Permission bits of a node: the stored mode, else the kind's default. |
| `duetfs_set_mode(dev, node_id, mode)` | chmod by node id (journaled). `kStatusReadOnly` / `kStatusNotFound` / `kStatusInvalid` (symlink, bits above 0o7777). |
| `duetfs_set_mode_path(dev, path, path_max, mode)` | chmod by path, following every symlink; resolve and store in one locked call. |
| `duetfs_update_mode_path(dev, path, path_max, clear_bits, set_bits)` | Masked chmod by path: stores `(mode & ~clear_bits) \| set_bits` as one read-modify-write under the same lock, so a concurrent chmod cannot lose bits. Only 0777 may be named. Follows no symlink: the caller expands symlinks inside its own root first, and any symlink component (intermediate or final) is `kStatusSymlinkLoop` with nothing stored. Backs `SYS_FILE_SET_MODE` (Win32 `SetFileAttributes` READONLY). |
| `duetfs_unlink_path(dev, path, path_max)` | Remove a file or empty directory. |
| `duetfs_truncate(dev, node_id, new_size)` | Set a file's logical size, growing extents as needed, freeing full tail blocks on shrink, and zeroing bytes exposed by later growth. |
| `duetfs_fsck(dev, repair, out)` | Walk metadata, verify per-block CRCs, recompute bitmap, optionally repair. |
| `duetfs_create_symlink(dev, path, path_max, target, target_max, out_node_id)` | Create a symlink; target stored inline. |
| `duetfs_readlink(dev, node_id, dst, dst_max, out_copied)` | Read a symlink's target. |
| `duetfs_link(dev, existing, existing_max, new, new_max)` | Create a hard link (increments target's link_count). |
| `duetfs_rename(dev, old, old_max, new, new_max)` | POSIX `rename`: move a name, replacing an existing target under the POSIX type rules. The kernel calls it through `DuetFsRenameTracked`, which retires a replaced node's generation. |
| `duetfs_rename_noreplace(dev, old, old_max, new, new_max)` | Linux `RENAME_NOREPLACE`: as `duetfs_rename`, but any existing target (even `old` itself) fails with `kStatusNameExists` and nothing changes. Check and move are one call. |

All ops take a `Device` descriptor with `cookie` + `read` + `write` +
`flush` callbacks, an identity (`cache_id`) and optional multi-block
callbacks (`read_many`, `write_many`). The crate constructs an internal `Fs` from the
descriptor on each call, performs the op, and lets the `Fs` drop.
Bitmap mutations auto-flush, so a successful return leaves the device
consistent.

**Kept mount state.** A mount reads the superblock, the journal
descriptor, the bitmap and up to 32 CRC-table blocks. That used to happen
on every call: 100 stats on a 128 MiB volume took 3,875 device reads. The
state is now kept between calls (`src/mount_cache.rs`) and the same run
takes 37, all of them in the first call, which still replays the journal
and verifies everything.

- The key is `Device::cache_id`: `(generation << 32) | block handle` for a
  block-handle device, 0 for a memory image, which is never kept. Block
  count and read-only mode must match too. `MakeBlockHandleDevice` pins its
  transfers to the generation it saw, so a device built for one medium can
  never read or write its replacement.
- Kept: superblock, layout, bitmap, CRC table, and up to 16 node-table and
  data blocks (directories, mostly), written through. Every use of a block
  still checks its CRC. At most about 200 KiB of kernel heap.
- A call takes the state out of the slot and returns it only after a clean
  finish. A device error, a block that fails its CRC (it may have been
  damaged on the way in only), a failed transaction, a read-only mount that
  needed the journal overlay, or an early return loses it, and the next
  call mounts normally.
- Format, fsck, the snapshot calls and the raw journal and block calls
  never use it and leave the slot empty.
- There is one slot for all volumes, under the metadata lock. Two handles
  naming the same medium therefore cannot hold different states. Work that
  alternates between two disk volumes mounts on every switch, as before.
- The first write of a call that runs on kept state re-reads the superblock
  and fails with `kStatusIo` if it changed.

**Multi-block transfers.** File data moves in runs of up to `kMaxRunBlocks`
(16 blocks, 64 KiB). Reads go from the device straight into the caller's
buffer. Writes are first copied into a private staging buffer (`WriteStage`,
up to 64 KiB, one block when memory is short), and both the checksum and the
device use that copy: page-cache writeback passes the live page of a shared
mapping, and a store to it between the checksum and the transfer would leave a
block that no longer reads. A contiguous 256 KiB read is 4 device calls (it was 64) and a
256 KiB write 12, journal included (it was 72). Every block of a run is
still checked against its CRC; if one is bad the call fails with
`kStatusCorrupt` and that run's part of the buffer is zeroed. When a device
has no such callback, refuses a run (a controller with a smaller limit) or
fails somewhere inside one, the crate moves single blocks for the rest of
the call. Metadata and journal writes stay one block per call in the same
order as before. The adapter hands 4-byte-aligned buffers to the block layer
directly and bounces only unaligned ones, a block at a time.

Known limit: code that writes a mounted DuetFS volume through the raw block
API instead of this one is not noticed by reads until the next write or
until the state is dropped. Code that puts another filesystem or a partition
table on a block device therefore calls `duetfs_forget_mounts()` afterwards;
the shell's `mkfs` and the installer do. Detach and re-registration change
the generation and are noticed at once.

**Metadata lock.** Every call that takes a `Device` holds one global
DuetFS metadata lock for the whole call (`src/meta_lock.rs`, backed by a
sleeping `sched::Mutex` in `kernel/fs/duetfs_block_dev.cpp`). Because each
call builds its own `Fs` and scans the node table and bitmap privately, two
unlocked creates used to pick the same free inode and publish over each
other; only single 4 KiB transfers were serialized. With the lock, each
call (open, allocate, directory update, journal commit) is atomic with
respect to every other. Lock order: metadata lock, then the block-I/O
bounce-buffer mutex. The kept mount state is only touched under it. Calls may sleep. Two cases take no lock: early
boot with no scheduler task (single-threaded) and a nested call by the
lock's owner. A call from inside a critical section, which cannot sleep
on the mutex, is **refused**: the lock reports `kMetaLockRefused`, the
FFI call fails with `kStatusInvalid` (`duetfs_probe` returns
`kProbeRefused`, never "not DuetFS") without touching the volume, and a
once-WARN (`FFI call inside a critical section refused`) names the
caller bug. It never runs unlocked. A 2026-12-12 scan of all 181 kernel
call sites found none under a spin lock or IRQ-off section. Host proof:
`ffi_concurrency_tests.rs` (four threads creating files on one shared
device; every inode is distinct and fsck is clean; a refused lock fails
the call) and `tests/host/test_w2j_duetfs_meta_lock.cpp`.

**Size limits.** Two different limits:

- **Per-call work cap:** `kMaxIoBytes` / `FFI_MAX_IO_BYTES` (4 MiB) bounds
  the bytes one read or write call moves, so one hostile call cannot pin a
  huge slice.
- **File-size ceiling:** the format limit. The on-disk `Node::size_bytes` is
  `u32`, so a file ends at `kMaxFileBytes` (4 GiB - 1; `FFI_MAX_FILE_BYTES`
  in `ffi.rs`). A write's end offset (overflow-checked) and a truncate's
  size share it; in practice free space binds first (images are at most
  128 MiB).

`tools/test/test-rust-ingress-hardening-contract.py` pins both checks.
A write past EOF also zero-fills the hole up to its offset with allocated
CoW blocks (as truncate-grow does) because the extent format has no unallocated
form. A hole larger than `kMaxHoleFillBytes` (4 MiB, mirrored by
`FFI_MAX_HOLE_FILL_BYTES`) past the live size is refused with
`kStatusHoleTooLarge` (Linux `EFBIG`) and the file is unchanged; the check and
the write share one metadata-lock hold. `duetfs_truncate` grow is still
volume-bounded. GAP marker at `duetfs_write_at`: sparse holes (an unallocated-extent
format change) would lift the refusal.
Until 2026-12-12 the FFI refused any write *ending* past 4 MiB, so no file
written through it could pass 4 MiB (truncate could still grow one).
GAP marker on `duetfs_write_at`: files past 4 GiB - 1 need a node format
with u64 sizes and u64 FFI offsets. Callers hold u64 positions and must
range-check before narrowing. Linux: a write starting at 4 GiB - 1 or past
it is `EFBIG`, one crossing it is shortened to end there
(`LinuxRegularWriteClamp`); truncate past it is `EFBIG` and a negative
length `EINVAL`; a size the file cannot hold is `EFBIG` (extent table full)
or `ENOSPC` (volume full); reads past 4 GiB return end-of-file. The Win32
router fails the call.
`tools/test/test-w2j-duetfs-offset-width-contract.py` fails if any
`static_cast<u32>` of an offset or size reaches these calls unguarded.

**Linux `renameat2`.** `RENAME_NOREPLACE` goes through
`duetfs_rename_noreplace` (atomic under the metadata lock).
`RENAME_EXCHANGE` returns `ENOENT` if either name is missing, otherwise
`EINVAL`, a GAP: DuetFS has no atomic two-name swap yet.

## VFS routing

`mount.cpp` registers `g_duetfs_ops` in the per-`FsType` vtable.
`VfsResolve("/duetfs/foo/bar")`:

1. The mount-point resolver in `mount.cpp` matches `/duetfs` against
   the table, hands back `(MountEntry{FsType::DuetFs, block_handle},
   subpath="/foo/bar")`.
2. `VfsResolve` calls `g_duetfs_ops.lookup(block_handle, subpath, &node)`.
3. `DuetFsLookup` builds a `Device` via `DeviceForMountHandleForGeneration(block_handle, generation)`, calls `duetfs_lookup`, and stuffs the result into a `VfsNode`. A reader opens the node the same way, with `expected_block_generation`, so a replaced disk fails the read.
4. The caller gets a `VfsNode` with `backend == VfsBackend::DuetFs`,
   `duetfs_node_id`, `duetfs_kind`, `duetfs_size_bytes`,
   `duetfs_child_count` populated. `VfsNodeIsDir / VfsNodeIsFile /
   VfsNodeSize` understand the new backend.

## Boot self-test

`duetos::fs::duetfs::DuetFsSelfTest()` runs against a SCRATCH
RAM image (`g_scratch_image`, 256 KiB in `.bss`) so the boot
mount stays untouched. It exercises:

1. mkfs round-trip: pre-mkfs probe rejects → mkfs returns Ok → post-mkfs probe accepts.
2. Lookup `/` returns the root dir, `node_id = 0`.
3. Create `/hello.txt`, write `"Hello, DuetFS v1!"`, read back, byte-compare.
4. Create `/etc` dir, create `/etc/version` file, write `"v1.0\n"`, lookup, stat the size.
5. `unlink /etc` on non-empty dir returns `kStatusDirNotEmpty`; `unlink /etc/version` succeeds; `unlink /etc` (now empty) succeeds; post-unlink lookup returns `kStatusNotFound`.
6. Truncate `/hello.txt` to 8 KiB (grow), then to 4 bytes (shrink); post-truncate lookup confirms the new size.
7. `lookup /..` returns `kStatusInvalid` (no parent climb).

A clean release boot drops the self-test entirely (`if constexpr
(kBootSelfTests)`); a debug build runs it on every boot.

## What a populated DuetFS volume looks like

```
/                       (root dir, node 0, parent_id = 0 self-loop)
├── etc/                node 1  (seeded at boot)
│   ├── version         "DuetFS v9 (kernel boot)\n"   (seeded at boot)
│   ├── root_mode       "duetfs\n"                    (seeded at boot)
│   ├── hostname        (future)
│   └── motd            (future)
├── bin/                (seeded at boot)
├── system/             (seeded at boot)
├── tmp/                (seeded at boot)
├── home/               (future)
│   └── <user>/         (future)
└── apps/               (future — sample PE/ELF executables)
```

The on-disk side of that tree is laid out flat: every node above
lives in the 64-entry node table (blocks 3..=6), and each
file/dir's data is one or more contiguous extents in the data
region (block 22 onward; the journal and snapshot slots occupy
blocks 7..=21). Compared to NTFS — which packs files into the MFT
(Master File Table) records, with small files held inline and
larger ones referencing extents called "data runs" — DuetFS is the
simplified shape: every node is fixed-size 256 B and every file's
data is in up to 8 extents listed inline on the node, plus up to 510
in a `DEXT` block. The conceptual
mapping is:

| DuetFS v9 | NTFS equivalent |
|---|---|
| Superblock | `$Boot` |
| Free-block bitmap | `$Bitmap` |
| Per-block CRC table | (none — DuetFS-specific integrity) |
| Node table | `$MFT` |
| Node | MFT record |
| inline extents | data runs |
| per-node xattr block | `:stream` / ADS (DuetFS xattrs, v8) |
| hard links (`link_count`) | hard links |
| symlink nodes | reparse points / symlinks |
| `DDIR` dirent blocks (linear) | INDX (b-tree directory index) |
| journal region (v5) | `$LogFile` |
| (none) | `$Secure` (ACLs — DuetFS has no ACLs yet) |

ext4 maps similarly: superblock → `$Boot`, block bitmap → `$Bitmap`,
inode table → MFT, inode → MFT record. Of the three, ext4's shape is
closest — DuetFS picks ext4-style fixed inodes over NTFS-style
self-describing records because fixed nodes parse with zero ambiguity
and the format stays trivially walkable from a Rust-only `no_std` crate.

## Pending work

Landed in Waves 3–5: multi-block CRC table (up to 32 CRC blocks = 128 MiB via
`DiskLayout::for_total_blocks`), journaled Copy-on-Write file-data and
snapshot-pinned directory writes, and single-level 4 KiB indirect extent blocks
(`Node::indirect_extent_block` at offset 168, `DEXT` magic, 510 indirect
entries -> 518 total extents per file with full CoW/journal/snapshot/CRC/`fsck`
support and automatic reclamation when shrinking `<= 8` extents).

Remaining work tracked in [`Roadmap.md`](../reference/Roadmap.md):

- B-tree directory index (when first directory grows past ~1000 entries).
- A direct GRUB DuetFS reader.
- Sparse holes (backlog: `fs-storage:duetfs-sparse-write-fills-volume`).
