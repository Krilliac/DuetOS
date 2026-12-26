# exFAT

> **Audience:** FS authors, interop-focused contributors
>
> **Execution context:** Kernel — process context, polling synchronous
> at probe time
>
> **Maturity:** Read + DuetOS-owned directory & file write (root +
> recursive subdirectories up to depth 32: `mkdir` / `create` /
> `in-place` / `append` / `truncate`). VFS-mounted read-only at
> `/disk/exfat<N>` with multi-component path resolution for volumes the
> ownership gate admits; Linux and Win32 programs and the shell read files
> there. The write functions are driver-level: only self-tests and host tests
> call them.

## Overview

[`kernel/fs/exfat.{h,cpp}`](../../kernel/fs/exfat.h) reads **and
writes** exFAT volumes for interoperability with cameras, SD cards,
and other removable media that Windows formats with exFAT instead
of FAT32 (any media > 32 GiB on a modern Windows host). It is
**not** a FAT32 extension; the directory entry shape and
free-cluster bitmap layout differ enough that the two backends are
kept as separate files.

The byte-parsing layer is Rust: `kernel/fs/exfat_rust/` is a
**production crate** (no_std) that owns the boot-sector probe,
geometry derivation, the FAT chain walker, and the dirent-set
decoder (File `0x85` + Stream-Extension `0xC0` + FileName `0xC1`
tuples). The C++ wrapper in `exfat.cpp` delegates parsing to the
crate and keeps block I/O, scratch management, the per-volume
registry, the write/flush paths, and the UTF-16 → ASCII glyph
filter (which draws on `util::Utf16CpToSafeAscii`).

## Why a Separate Backend

FAT32 and exFAT share the same boot-sector heritage and the same
0x55AA signature at offset 510, but everything above that
diverges:

- Directory entries are 32 bytes in both formats, but exFAT
  encodes a single logical "file" as a **triad** (primary File
  Directory Entry `0x85` + stream-extension `0xC0` + 1–17 file-name
  entries `0xC1`), each carrying 15 UTF-16 chars of the name. FAT32
  uses an LFN chain of `0x0F` entries plus an 8.3 short name with
  a per-fragment checksum.
- exFAT has no FAT-style 8.3 fallback. Filenames are always Unicode.
- The free-cluster map is an explicit allocation bitmap entry on
  the root directory, not the per-cluster `FAT32_FREE` value.

Forking the parser was cheaper than overloading FAT32 with both
formats. Probe routines (`Fat32Probe` / `ExfatProbe`) sniff the
boot sector first and dispatch by signature.

## What Lives in v0

- **Signature probe.** Reads sector 0, validates the literal
  `"EXFAT   "` string at offset 3 (`EXFAT` plus three spaces) and
  the boot signature at offset 510.
- **Boot sector record.** Captures `bytes_per_sector_shift`,
  `sectors_per_cluster_shift`, FAT offset/length, cluster heap
  offset/count, and `first_cluster_of_root` into a `Volume` struct.
- **Root directory walk.** Follows the full root-directory FAT chain
  (up to `kMaxRootDirClusters = 1024`, with Brent cycle detection) via
  `RootDirCursor` / `NextFileDirentSet` and decodes multi-sector and
  cross-cluster dirent sets (up to 255-char names = 19 × 32-byte slots)
  into `DirEntry` records containing name (256-byte buffer), FAT-style
  attribute byte (0x10 = DIR, 0x20 = ARCH), first cluster, valid-data
  length, and size.
- **Per-volume registry.** Up to `kMaxVolumes = 8` exFAT volumes
  tracked; each volume caches up to `kMaxDirEntries = 32` root
  entries on probe (`ExfatFindInRoot` searches this cached snapshot),
  while on-disk create/append/truncate operations traverse the complete
  multi-cluster root chain via `FindDirentSet` (`ExfatCreateInRoot`,
  `ExfatAppendInRoot`, `ExfatTruncateInRoot`).
  Look up by index via `ExfatVolumeByIndex`.

## API

| Function                  | Purpose                                                                       |
|---------------------------|-------------------------------------------------------------------------------|
| `ExfatProbe(handle)`        | Sniff a block device; on `EXFAT` signature, parse the boot sector and root. |
| `ExfatVolumeCount()`        | Live volume count.                                                          |
| `ExfatVolumeByIndex(i)`     | Stable pointer to the `Volume` record for inspection.                       |
| `ExfatVolumeInfo(i, epoch, out)` | Copy the mount epoch, block identity, root cluster and read-only flag of slot `i` under the driver lock. Epoch 0 takes the current mount. |
| `Exfat{FindByPath,ReadAt,ReadPath,ListDir}Pinned(i, epoch, ...)` | The calls the VFS uses: they fail once slot `i` holds another mount. |
| `ExfatScanAll()`            | Iterate every registered block handle and call `ExfatProbe`.               |
| `ExfatRefreshVolume(index)` | Re-walk the root directory for registry slot `index` in place. Needed after mutating a volume through a caller-owned working copy (the mutation API takes `Volume*`, but `ExfatVolumeByIndex` only hands out `const Volume*`) — resyncs the registry's own cached listing before a reader (e.g. the VFS path) goes through it. |
| `ExfatFindInRoot(v, name)`  | Look up a root entry by name; returns the cached `DirEntry` or nullptr.     |
| `ExfatReadAt(v, e, off, out, len)` | Offset-aware read-only access (mirrors `fat32::Fat32ReadAt`); for a volume the caller keeps mounted. Fails closed (-1) on corrupt metadata — nonzero size with no valid first cluster, or a FAT chain that ends before the written part of the file is satisfied — rather than returning something that looks like EOF or a short read. Disk is read only up to ValidDataLength; the rest of the file reads as zeros. |
| `ExfatWriteInPlace(...)`    | Write `len` bytes at `offset` within an existing root file (FAT chain walk + flush). |
| `ExfatAppendInRoot(...)`    | Append to a root file, extending the FAT chain, then flush. Growing refuses (-1, nothing written) a file whose chain loops, is shorter than its recorded size, exceeds 65536 clusters, or has a cluster the bitmap calls free; shrinking a chained file to more than 0 bytes refuses a loop, a free cluster, a chain too short for the new size, and a result above 65536 clusters. A contiguous file above 65536 clusters, or with a free cluster, cannot be resized at all, not even to 0. Clusters shared with another file are left to fsck. Clusters behind the size (a power cut during a shrink) are used before new ones. |
| `ExfatCreateInRoot(...)`    | Create a new root file from a byte buffer, then flush.                      |
| `ExfatTruncateInRoot(...)`  | Grow / shrink a root file's logical size (zero-fill on grow), then flush.   |
| `ExfatFindByPath(v, path, out)` | Recursive case-insensitive path lookup across nested subdirectories (depth ≤ 32, cycle-checked, supports both FAT-chained and contiguous `NoFatChain=1` dirs). |
| `ExfatListDir(v, path, out, max)` | Enumerate root (`""`/`"/"`) or nested subdirectory entries across full multi-cluster chains. |
| `ExfatMkdir(v, path)`       | Create a subdirectory on a DuetOS-owned writable volume (allocates/zeros cluster, updates parent StreamExtension on growth, rolls back on failure). |
| `Exfat{Create,Append,Truncate}AtPath(...)` | Path-addressed file create, append, and truncate inside root or nested subdirectories (with `NoFatChain=1` FAT materialization on growth). |

All write paths refuse a read-only device (`BlockDeviceIsWritable`)
and route a `BlockDeviceFlush` through to non-volatile media on
success. `ExfatReadAt` and the write path share a block-IO scratch
buffer (`g_write_scratch`) serialised by `g_exfat_mutex` /
`ExfatGuard` (`fs/exfat.cpp`) — a direct mirror of FAT32's
`g_fat32_mutex` / `Fat32Guard` — since exFAT reads are now reachable
from concurrent VFS callers.

### Transfer and allocation cost

- **File data moves in runs.** `TransferSpan` coalesces consecutive clusters
  (a `NoFatChain` stream is one run) and `TransferRun` moves up to 64 KiB per
  command straight to or from the caller's buffer; only a partial first or
  last sector is read-modify-written through `g_write_scratch`. 64 KiB is what
  the NVMe staging buffer accepts. A failed command is retried at 4 KiB and
  then one sector, so a controller with a shorter limit works, and a failed
  write leaves everything before the bad sector written and the rest
  untouched. A buffer that is not 4-byte aligned moves 4 KiB per command.
- **FAT sector cache and chain position.** The FAT sector used last stays in
  memory (write-through), and the driver remembers where the last transfer
  stopped in its chain, so a sequential reader does not re-walk it. Both are
  dropped on mount, forget and `ExfatRefreshVolume`; the position also on
  every FAT write. Both belong to the block generation of the volume and are
  used only while it is the device's: a disk pulled and put back on the same
  port keeps its handle, and may have been written elsewhere
  (`test_exfat_device_change`; the volume itself is refused then, see
  "Threading & Locking Model"). Code that changes the media
  of a mounted volume behind the driver without a new generation must call
  `ExfatRefreshVolume`.
- **Allocator.** `AllocateRun` reads the bitmap up to 4 KiB at a time, scans it
  by word from a per-device hint (first cluster that may be free; lowered on
  every free, cleared on mount) and wraps once, over every cluster the bitmap
  file describes. A free run is taken with one bitmap write and one write per
  FAT sector.

1 MiB contiguous on 4 KiB clusters costs 19 commands to read or overwrite;
allocating 8 clusters with 10,000 in use took 80,052 reads and now stays under
50 (`test_exfat_multisector`, `test_exfat_allocator`).

### Crash ordering

Writes follow the same durable invariants as FAT32 (see
[FAT32 crash consistency](FAT32.md#crash-consistency-durable-ordering)),
with the allocation bitmap as the authority for "free":

- **Grow** (`GrowChain`): the new run is built detached (bitmap bits, FAT
  links, zeroed clusters), flushed, and only then linked from the tail of a
  published chain; the call ends with a flush, so the caller's publishing
  write (Stream-Extension size / first cluster, or a new dirent set) always
  follows a flush covering the new clusters; a failed flush after the link
  fails the operation before any size is published. Create also flushes the
  payload before planting the dirent set; a just-materialized `NoFatChain`
  chain is flushed before the Stream Extension drops the flag.
- **Append / truncate-grow**: the appended bytes (or the zeroed slack of the
  old last cluster) are written and flushed BEFORE the Stream Extension
  publishes the new size, so a crash never shows stale bytes past the old end.
- **Dirent set planting**: every slot of the set that holds the
  end-of-directory marker first becomes an unused File entry (0x05), so an
  in-use entry never sits behind a 0x00 terminator (which
  `FindFreeSlotsInDir` refuses, blocking every later create in that
  directory). A set within one sector is ordered by sector atomicity; a set
  spanning sectors gets a flush after the stamps and another after the
  secondaries, so the primary (which makes the set live) never lands before
  them. In-use secondaries past their primary's SecondaryCount (orphans of a
  torn create) are reclaimed as free slots.
- **Rollback after a failed publishing write** (primary dirent slot, Stream
  Extension): the write may still have reached the media, so the clusters are
  leaked, never freed. Every leak, and every failed flush after a completed
  operation, sets the boot sector's VolumeFlags.VolumeDirty bit (offset 106,
  bit 1; outside the boot checksum) so Windows / fsck.exfat check the volume;
  DuetOS never clears it.
- GAP: VolumeDirty is set only after a leak or failed flush, not before the
  first metadata change of every mutating operation (and cleared at a clean
  unmount) - so a crash mid-operation leaves the bit clear.
  exFAT has no clean-unmount hook yet (only `ExfatForgetVolume`, also used on
  device loss); revisit when one lands.
- **Shrink** (`TruncateLoc`): (flush if materialized) -> W Stream Extension
  -> flush -> W FAT[last kept] = EOC -> flush -> free the tail (FAT + bitmap)
  -> flush. A failed flush stops before any release (the tail leaks, WARN).
- A device with no flush support (`kBlockFlushUnsupported`) proceeds in
  issue order with one WARN per device.

Host-tested with a volatile write-cache model (`test_exfat_multisector`:
shrink, grow, append across clusters and inside the slack, create, mkdir),
a failed post-link flush, and a landed-but-failed primary write. GAP: a Stream-Extension patch whose File
and Stream entries straddle a sector can persist one of the two; our reader
takes size and first cluster from the Stream entry alone (no SetChecksum
check), so it sees the old or the new record, but a foreign checker would
flag the SetChecksum until the set is rewritten.

## Directory Entry Shape

```
0x85  File Directory Entry        ─┐ One logical file = one triad:
0xC0  Stream Extension              │   primary File + Stream + Name(s)
0xC1  File Name (15 UTF-16 chars) ──┘
0x00  End of Directory             stops the walk
```

UTF-16 names are decoded to ASCII; non-ASCII code points map to
`'?'` (v0 limit — full Unicode renderer is downstream of the
console / GDI surfaces).

The high bit of the type byte distinguishes "in-use" (1) from
"deleted" (0). The walker rejects every entry with the high bit
clear.

## Reading from programs

- **Linux** `open` / `read` keep volume slot, mount epoch and path in the fd.
- **Win32** `CreateFile` for reading works on `/disk/exfat<N>/...`
  (`FsBackingKind::Exfat` in `file_route.cpp`). The handle keeps the same three
  values, so after an unmount or a replaced volume reads fail instead of
  reaching the new volume. A handle asked for read and write is opened
  read-only, as on every read-only mount; write-only opens and directories are
  refused. Child processes can inherit the handle.
- **Shell** `cat` streams exFAT (also ext4 and NTFS) files of any size. The size
  is the one the metadata claims, so `cat` checks for Ctrl+C before every piece,
  on every file system, and ends when a pipe or drsh takes no more. When another
  disk comes into the slot meanwhile, that is a read error.

Host tests: `test_dp_file_route_security` (`exfat_open_and_read`),
`test_shell_cat_foreign_rofs`.

## Known Limits / GAPs

- **No POSIX mode or owner.** Linux `chmod` / `chown` on an exFAT object
  follow the FAT32 rule (silent no-op, see
  [FAT32](FAT32.md#known-limits--gaps)), but the Linux ABI maps every exFAT
  target read-only, so today they answer `EROFS`, as Linux does for a
  read-only mount.
- **Root-directory listing snapshot cap (`kMaxDirEntries = 32`).**
  Multi-cluster root directory walking, slot-granular RMW across sector
  and cluster boundaries (up to 255-char / 19-slot dirent sets), and
  automatic root-directory chain growth with rollback on allocation
  failure are all live (`exfat_selftest.cpp` Phases 8–9 and
  `tests/host/test_exfat_multisector.cpp`). The in-memory `Volume`
  registry still caches the first `kMaxDirEntries = 32` entries for
  quick inspection, while on-disk lookup and write operations traverse
  the full root FAT chain. Every directory walk ends after
  `kMaxDirClusters = 1024` clusters or `kMaxDirBytes` (256 MiB, the format's
  limit for a directory), whichever comes first.
- **Subdirectory recursion & multi-component VFS landed (Wave 9).**
  `ExfatFindByPath`, `ExfatListDir`, `ExfatMkdir`, and
  `Exfat{Create,Append,Truncate}AtPath` walk and mutate arbitrary nested
  subdirectories up to `kMaxSubdirDepth = 32` (handling both FAT-chained
  and `NoFatChain=1` directories and updating parent Stream-Extension
  sizes/checksums on growth), wired into VFS `ExfatLookup`
  (`exfat_selftest.cpp` Phase 10, `tests/host/test_exfat_subdirs.cpp`).
- **Foreign read-only interop & on-disk Up-case Table collation landed (Wave 11).**
  `ExfatMountForeignReadOnly` / `VfsMountForeignExfatReadOnly` mount non-DuetOS
  exFAT volumes strictly read-only (`read_only = true`, zero `BlockOwnedRegionAdd`,
  all mutating APIs fail closed). Mounts of one device share its volume;
  `ExfatReleaseForeignVolume` drops one claim and the last forgets the volume,
  as for [FAT32](FAT32.md). The Rust + kernel parser decodes uncompressed
  and `0xFFFF` run-length compressed Up-case Tables (entry type `0x82`) with
  32-bit checksum verification for non-ASCII BMP case-insensitive lookup and
  name hashing, falling back cleanly to ASCII folding when absent or corrupt
  (`exfat_selftest.cpp`, `tests/host/test_exfat_subdirs.cpp`, `tests/host/test_fs_wave11.cpp`).

## Threading & Locking Model

All ops run in process context, polling-synchronous, and do not sleep
across DMA. Three scratch buffers (`g_dir_scratch`, `g_set_scratch`,
`g_write_scratch`), the volume registry, the FAT sector cache, the chain
position and the allocation hints are guarded by `g_exfat_mutex` through
`ExfatGuard`: a sleeping mutex, re-entrant for nested calls, bypassed only
before the scheduler runs.

A volume keeps the block generation it was mounted on
(`Volume::block_generation`) and every read, write and flush names it. After
the device behind the handle was detached or replaced, the volume only
returns I/O errors, as FAT32 and DuetFS do; the caches are keyed by the
generation too. It keeps its slot until it is unmounted, and mounting the
handle again reads the new disk into another slot
(`tests/host/test_exfat_stale_device.cpp`).

An unmount empties the slot and the next mount can take it. Every mount draws a
new epoch (`ExfatVolumeEpoch`); a resolved `VfsNode` carries it in
`expected_mount_incarnation`, and every lookup, read and listing of that node
fails when the slot has another epoch
(`tests/host/test_vfs_remount_read.cpp`).

## Capability / Privilege Surface

Write functions are driver-level and used only by self-tests and host
tests; every ABI sees these volumes read-only. Programs can read these
volumes through the Linux ABI only (gated by `kCapFsRead`); the kernel
shell can also read them. A Win32 `CreateFile` on an exFAT file fails.
See [`security/Capabilities.md`](../security/Capabilities.md).

## Reference

The on-disk format is published in
[Microsoft's exFAT specification](https://learn.microsoft.com/en-us/windows/win32/fileio/exfat-specification).
The walker matches the spec for the entry-type values, signature
strings, and triad ordering.

## Related Pages

- [FAT32](FAT32.md) — sibling backend for ≤ 32 GiB volumes.
- [VFS](VFS.md) — `VfsBackend::Exfat` is wired into the per-FsType
  lookup vtable; reads dispatch through `ExfatReadAtPinned`, and subdirectory
  paths resolve.
- [Mount Registry](Mount-Registry.md) — `FsType::Exfat` volumes
  auto-mount at `/disk/exfat<N>` (read-only) once the boot-tail
  `ExfatScanAll` probe admits them.
- [GPT](GPT.md) — partition discovery feeds the probe path.
