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
against the block device — none sleep across DMA. Locking is
**per-volume** (`VolumeLockState` in `kernel/fs/fat32.{h,cpp}`): each
mounted volume owns its own `sched::Mutex` (lockdep class
`kLockClassFat32Mount`, with bounded Priority Inheritance), per-volume
`io_scratch`, per-volume `fat_cache`, volume-scoped `PathCache` (with
a lock-free seqlock fast path `PathCacheGetSeqlock`), per-volume
`alloc_rover`, and `VolumeSlotGuard` unmount draining (pinned by
`tests/host/test_fat32_concurrency_wave14.cpp`). Operations on distinct
FAT32 volumes proceed in parallel; dropping a single volume's mutex
around its own slow `BlockDeviceRead` remains deferred until a
single-volume write-heavy profile warrants it.

## Capability / Privilege Surface

FAT32 access is gated in the **syscall layer**, not in `kernel/fs/`; the
FS backend trusts that the gate already ran. The Linux ABI checks it in
`kernel/subsystems/linux/syscall_io.cpp`, `syscall_fs_mut.cpp` and
`syscall_file.cpp`. For Win32, `SYS_FILE_OPEN` checks `kCapFsRead` and
`SYS_FILE_UNLINK` checks `kCapFsWrite` in the handler, `SYS_FILE_WRITE`
checks `kCapFsWrite` in the file router, `SYS_FILE_READ` has no
capability check (the open handle is the authority), and the other file
calls are rows in `cap_table.def` checked by `SyscallGate`. See
[`security/Capabilities.md`](../security/Capabilities.md).

### System-reserved paths (enforced inside the mutators)

`kCapFsWrite` is not enough to touch the boot chain or the persisted trust
state. On **every volume carrying the DuetOS ownership marker, plus the
selected system volume and ESP** these paths are reserved:

- `/boot` and everything below it (`grub/grub.cfg`, `duetos-slot.cfg`, the
  staged slot kernels, `.duetos-installed`);
- `/EFI` and everything below it (the firmware-loaded
  `/EFI/BOOT/BOOTX64.EFI` the installer and updater stage);
- the root files `GUARD.DAT`, `TPMBASE.DAT`, `SEALKEY.DAT`, `AUTH.DUE` and
  `AUTH.DUET`, plus any name built from one of them with a `.`, `~` or space
  suffix (`GUARD.DAT.tmp`).

The predicate is `fs::PathIsSystemReservedShape` /
`fs::IsSystemReservedPath` (`kernel/fs/system_reserved.h`). It compares whole
segments case-insensitively, skips `.`, collapses `..`, and counts a path as
reserved when any prefix of that walk is.

Every marker volume is gated whether or not selection picked it, so probe
order and the window before selection never leave a DuetOS boot chain
ungated. The selected system volume and ESP are also gated by block handle,
so a `Volume` copy with altered marker fields is still refused. A foreign
writable FAT32 volume (a user's own stick being made into a boot stick) is
not gated. Today that exemption is defensive only. Foreign volumes are
mounted read-only (`Fat32MountForeignReadOnly`), so the registry holds no
writable foreign volume. The rule is in place for a future read-write
interop mount.

### System-volume selection (install record)

`Fat32SystemVolume()` and `Fat32EspVolume()` come from the selection in
`kernel/fs/system_volume.{h,cpp}`. The installer records each volume's
identity in a reserved root file, `SYSVOL.DAT` (64 bytes: magic, roles
System / Esp, identity kind, partition GUID, a random install id shared by
the ESP and system volume of one install, CRC32). The system volume is the
one writable owned non-RAM volume whose record names its own GPT partition
GUID. Probe order plays no part. Only fixed, non-USB disks present at boot
can hold the system volume; a volume on USB is treated as foreign.

A selection, from the records or by legacy adoption, is only made at the
end of a probe-all pass, which sees every registered block device. A single
`Fat32Probe` that adopts a new owned volume runs the decision again too,
but there it can only revoke a selection, fill in a missing ESP, or defer
to the next probe-all pass. So a self-consistent stick that probes alone is
never selected before the real install's volumes are seen. Boot runs a
probe-all once storage is up. At the end of device bring-up
`SystemVolumeSettleStart` runs a late storage pass
(`SystemVolumeLateStoragePass`: a GPT probe of whole disks and a
`Fat32ProbeNewBlockDevices` probe of devices registered or replaced since
the last probe-all, RAM disks excluded, then one full selection pass) and
starts the `sysvol-settle` task, which repeats it every 0.5 s until 30 s
after the last non-RAM block registration, and for 5 minutes at most.
Every GPT / FAT32 probe-all at boot holds one storage-pass mutex, because
`GptProbe` scans with static scratch. That covers the first probe, the
settle task, and the deferred `peexec=` / `elfexec=` volume waits with
their per-device `Fat32Probe` retries (`SystemVolumeStorageProbeAll`).
The window is checked before each pass, so no pass starts after it
closes. Each settle pass also notices a selected device that vanished
without any new adoption (the block layer does not notify the FS) and
revokes it. The installer's own `GptProbe` (`fs/installer.cpp`) holds the
same mutex.

**After the settle window.** When the window closes the task freezes
selection (`SystemVolumeFreezeSelection`) and becomes the hotplug watcher
(serial line `[sysvol] hotplug watcher armed`):

- New-volume transitions are frozen: a volume that appears later can never
  select, contradict (revoke) or fill in the ESP, even on a full pass, and
  the latched decision (including the Ambiguous / NoMatch tamper state that
  `SystemVolumeUnavailable` reports) is returned unchanged.
- Vanish-revocation stays live: a selected system volume or ESP that is
  forgotten or whose block generation moved still revokes.
- Every second (`kSystemVolumeHotplugPollTicks`) the watcher compares the
  non-RAM block registry fingerprint (handles plus generations) and, when it
  moved, runs `SystemVolumeLateStoragePass` under the storage-pass mutex: a
  GPT probe of new whole disks, then `Fat32ProbeNewBlockDevices`. A disk or
  stick attached later gets its partition views, but its FAT32 volumes are
  refused as foreign, even on a re-attached DuetOS disk. Mount them
  read-only with `mount -t fat32`.
- GAP: those volumes are not mounted under `/disk/N`; the hot-plug
  auto-mount policy (including `/disk/N` slot naming) is not wired.

Host tests: `TestFrozenSelectionAfterSettle` in
`tests/host/test_system_volume_w2r.cpp` and the
`system_volume_frozen_tamper_l15` binary built from the same file. The state machine (`Fat32SelectionState`) works like
this:

- **Unresolved:** the decision is made again on the next adoption.
- **Selected:** chosen from the install records.
- **Provisional:** chosen by legacy adoption.
- **Revoked:** nothing is selected for the rest of the boot.

A selection never moves to another volume.

- **A copied record** on another partition does not match its GUID and is
  ignored with a WARN.
- **Two self-consistent system records** (a stick forging its own): nothing
  is selected. The system files stay RAM-only. The result is denial, never
  takeover.
- **A recorded volume next to an unrecorded legacy install** (a volume
  holding `/boot/duetos-slot.cfg`, `/boot/.duetos-installed`, `GUARD.DAT` or
  `TPMBASE.DAT` without a record): nothing is selected, in either probe
  order. Otherwise a stick carrying its own record would beat a real
  install that predates records.
- **Records present, none matching:** nothing is selected and no migration
  runs.
- **No record anywhere** (installs that predate this): legacy adoption runs
  only from a probe-all pass, never from one device probing alone. Volumes
  holding install evidence must all sit on one disk, otherwise nothing is
  selected. The system volume is the first candidate on that disk (the
  first candidate overall when nothing holds evidence). The ESP is the
  first volume there that holds `/boot/duetos-slot.cfg`. Both records are
  written all or nothing, with a WARN. This is trust on first use, and
  sealing slice 4 binds the identity into the sealed key blob.
- **A later volume contradicts the selection** (a second matching record,
  legacy evidence), or the selected volume vanishes: the selection is
  revoked. "Vanishes" covers a forgotten volume and a block device
  generation change, i.e. the device was replaced behind the same handle.
  A selected ESP is held the same way: it vanishing or being contradicted
  revokes, it is never refilled. A missing ESP may still be filled in
  later.
- **Self-consistent stick before the real disk registers:** a stick with
  its own record that is alone at the probe-all pass is selected until the
  real install's disk is probed; then the contradiction revokes it. Like
  the legacy trust window, sealing slice 4 closes this.
- **MBR partitions** are never candidates: their views are read-only
  ([GPT](GPT.md), "MBR disks"), and a candidate must be writable.
- **Media without a partition table** (whole-device FAT32):
  the record's install id is the only distinguishing value. Copying
  `SYSVOL.DAT` to another such stick forges it, and selection then turns
  ambiguous and picks nothing.
- **RAM disks** (self-test scratch disks) are never candidates.

A revoke runs the hooks registered with `SystemVolumeOnRevoke`. The TPM
sealed baseline re-publishes boot integrity as CHANGED, with a
`baseline=UNAVAILABLE system-volume=revoked possible-tampering` line. Guard
withdraws the GUARD.DAT exceptions that volume supplied and rewrites its
RamVol copy. GUARD.DAT itself is not rewritten, because a revoked
selection has no volume. Two recorded
installs attached at once read as "several DuetOS installs present; system
volume undecided": a configuration problem, still fail closed.

`SystemVolumeUnavailable()` tells consumers of the system files apart from
"no DuetOS volume": it is true when the latest decision was Ambiguous or
NoMatch, or a selection was revoked or its volume vanished. Then the TPM
sealed baseline loads its store as an I/O error (outcome Error, boot
integrity CHANGED, with a `baseline=UNAVAILABLE ... possible-tampering`
line and a WARN), never as absent (NoStore, UNPINNED), and GUARD.DAT
loading logs "system volume UNAVAILABLE". Contract:
`tools/test/test-sysvol-unavailable-contract.py`.

Reserved names also match with trailing dots or spaces (`/EFI.`, `/boot `,
`GUARD.DAT. `). Windows and UEFI firmware drop those, so the shapes name
the same directory or file.

Every public mutator runs the gate with the volume guard held, before it
changes anything (`kernel/fs/fat32_reserved.cpp`). That covers create, write
by path, append, truncate, delete, mkdir, rmdir, replace, and both rename
source and rename target. The identity-addressed calls
(`Fat32WriteInPlace`, `Fat32AppendAtSlot`, `Fat32TruncateAtSlot`) are gated
too. They resolve the live record and refuse it when it is a reserved root
file, the `/boot` or `/EFI` record, or a record inside one of those trees.
An open fd therefore cannot write a reserved file either. The verdict for a
record location is cached per volume slot until the next path-addressed
mutation or registry change, so fd writes and mmap writeback do not walk
the directory trees on every call. `Fat32WriteInPlace` of an entry with no
slot identity fails closed outside a scope; every lookup and walk fills
`slot_pos`, so only hand-built entries reach that case. The Linux
syscalls, the native and Win32 `/disk/<idx>/` routes, the kernel shell and
in-kernel apps all reach the same gate.

Every directory walk the identity gate decides from (the root pass that
finds `/boot` and `/EFI`, the breadth-first walk of their subdirectories,
and the root-record name lookup) uses `WalkDirOnDisk`: the whole chain up
to the 2 MiB FAT32 directory maximum, failing (and so refusing) past it or
on any read or link error. `WalkDirChain` is not used there because it
stopped after 64 clusters and reported the walk complete (it now fails past the same 2 MiB bound); until 2026-12 a
reserved directory recorded past that point (a `/boot` subdirectory, or
`/boot` itself in a long root) was never queued, and a write by identity
into its tree was allowed. A chain-membership test (`ChainHolds`) that
cannot read a link, or runs into a cycle, answers `Unknown`, which refuses
and is never cached.

The only way through is `fs::SystemFileWriteScope(vol)`, an RAII object that
holds the volume lock and marks the volume for its lifetime. The volume lock
is exclusive, so only FAT32 calls made by the scope's own task see the mark.
The kernel's system-file writers take it: `SaveDiskExceptions`,
tpm-baseline `SaveStore`, and the installer / updater ESP writers
(`StageFallbackKernel`, `WriteSystemSentinel`, `InstallEvidenceRollback`,
`StageFileVerified`, `StageBootArtifacts`,
`PersistSlotStateWithRoot` (which the heartbeat, updater and shell
`bootslot` reach through `PersistSlotState`), and the updater's
`EnsureEspDirectory`). `Fat32Format` stamps every volume it formats as
DuetOS-owned, so an installed ESP can be the system volume. Syscall,
subsystem and `file_route` code must never construct one or call a deputy
that does (the installer / updater entry points above), and
`tests/host/test_system_reserved_w2r.cpp` scans those TUs for both.

A refusal returns the mutator's normal failure value (`-1`, `false`,
`Fat32ReplaceStatus::OldPreserved`) and logs a rate-limited WARN on the 1st,
2nd, 4th, ... refusal.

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

Cluster chains are walked through the FAT (file allocation table) one
link at a time, through a per-volume cache of one 4 KiB FAT window, 1024
links (`internal::ReadFatLink`, `kernel/fs/fat32.cpp`; when the window cannot be
read, the one sector that holds the link is tried alone). A link read has three
outcomes: `Next` (a data cluster inside the volume), `End` (an
end-of-chain mark, 0x0FFFFFF8..0x0FFFFFFF) and `Error`. `Error` covers a
failed FAT sector read, a source cluster that is not a data cluster, and
an invalid link: free (0), reserved (1, 0x0FFFFFF0..0x0FFFFFF6), bad
(0x0FFFFFF7) or past the volume. It WARNs once per occurrence.

**An error is never the end of the chain.** Before 2026-12 a failed read
returned 0x0FFFFFFF, and the write paths took it for the tail. Create in
a full directory linked the fresh cluster after the first cluster whose
link read failed. When the FAT read then succeeded inside
`WriteFatEntry`, a mid-chain link was overwritten and every entry behind
it was orphaned. Append, write-past-end, truncate and rmdir had the same
fault (rmdir saw a cut-short directory as empty and freed it). Every
chain walk now aborts on `Error`:

| Path | On a link `Error` |
|---|---|
| `ReserveRunInDir` / `FindFreeRunInDir` (create, mkdir, rename planting) | fails, grows nothing (`FreeRun::IoError` is distinct from `Full`) |
| `FindInDirByName` (every "name exists?" probe before a create) | `DirFind::IoError`, never `Absent`; walks with `WalkDirOnDisk` (whole chain, 2 MiB bound) |
| rmdir emptiness test (`DirHasOnlyDots`) | not empty (refuses), via `WalkDirOnDisk` |
| append / write-past-end tail walk | -1, no data, link or size written |
| truncate | the cut point's link is read before the size store; -1, nothing written |
| `WriteInPlace` | -1 |
| `Fat32ReleaseChain` / rollback `FreeClusterChain` | stop before freeing the cluster, leak the rest (volume stays dirty, fsck probe) |
| `WalkDirOnDisk`, `WalkDirChain` | return false (lookups fail rather than miss) |
| `Fat32ReadFile` / `ReadAt` / `ReadFileStream` | -1 / false, never a short file |
| reserved-path gate (`ChainHolds`, and its tree walks via `WalkDirOnDisk`) | `Unknown`, which refuses (fail closed) |
| `RecordInRootDir` | "maybe": the root snapshot is refilled |

The raw `internal::ReadFatEntry` (error reads as 0x0FFFFFFF) is left only
for `Fat32Trim`, which discards free (0) entries only, so an error is the
safe "not free". `WalkDirChain` bounds a directory by the FAT limit (`kMaxDirBytes`, 2 MiB = 65536 records): a chain still going past it (corrupt or cyclic) fails the walk instead of reading as complete, so a name in the 66th cluster resolves and a cyclic directory is an error (a root that does this refuses the mount, `RootWalkFailed`). `Fat32ListDirByClusterChecked` reports a failed walk; directory snapshots, the Trash emptier, the SxS assembly probe and `open_by_handle_at` use it and fail rather than act on a partial listing, and `Fat32FindInDirByCluster` resolves a name in the whole directory for the mount fallback. GAP: the legacy `Fat32ListDirByCluster` (display callers) still returns the entries read so far on an I/O error. Write decisions (name probes, the rmdir emptiness test, the reserved-path gate) walk with `WalkDirOnDisk`. Host test: `test_fat32_link_error_b2f` uses a fault device
that fails chosen sector reads (persistent, fail-then-succeed, or one-shot),
plus planted free, reserved, bad and out-of-range links. It has a case for
each row above (the run-reservation row through create only, not mkdir or
rename), and for the reserved gate with `/boot` records planted past the
64th cluster of `/boot` and of the root.

## Cluster size

Clusters from 512 bytes to 64 KiB are supported. `Fat32Format` picks 512
bytes up to 260 MiB, 4 KiB up to 8 GiB, 8 KiB up to 16 GiB, 16 KiB up to
32 GiB and 32 KiB above that, like Windows and mkfs.fat.

The per-volume scratch is 4 KiB (`kScratchBytes`): one sector always fits, a
cluster may not. **Never move cluster contents by `sectors_per_cluster`.**
Every path that touches them takes `ClusterPiece`s, which cannot be larger
than the buffer in use by construction (`NextClusterPiece`, `fat32_geometry.h`):

| Path | Helper |
|---|---|
| `Fat32ReadFile`, `Fat32ReadAt`, `Fat32ReadFileStream` | `ReadChain` (runs, see below) |
| `WalkDirChainFrom`, `SystemVolumeLookupRootFile` | `ReadClusterPiece` (reads only the sectors asked for) |
| create, append, `Fat32WriteInPlace`, `Fat32WriteAtPath` | `StoreRun` / `StoreInChain` (runs, see below) |
| new directory clusters | `ZeroCluster` |
| FAT links, directory records, the clean bit | one sector at a time |

Until 2026-12 the mount path refused any cluster over 4 KiB while the
formatter already chose larger ones, so an install to a disk over about
8.5 GiB erased the disk and then stopped with `SystemFormatFailed`.
`Fat32Format` now applies the mount path's own geometry check before its first
write and refuses a device whose sector size is not 512 bytes (GAP: 4Kn
disks), so it never destroys a disk it cannot use.
It zeroes the root cluster before the FATs, so a format that dies half way over an
older volume leaves an empty root instead of names whose clusters are gone. A
device flush between the two keeps that order through a power cut on a disk with a
volatile write cache; a device without a flush command gives no such promise.

A directory holds at most 65536 records (2 MiB): 512 clusters of 4 KiB, but
only 64 of 32 KiB or 32 of 64 KiB. `ReserveRunInDir` reports a directory of
that size full instead of growing it, because every walk of a longer one
fails and would hide all of its entries. The strict root lookup stops after 64
clusters of any size.

GAP: `AllocateFreeCluster` looks at the first 1,000,000 clusters only
(`kFat32AllocScanHardCap`), so a volume with more reports "full" early (about
3.8 GiB in on an 8 GiB volume with 4 KiB clusters).

Host test: `test_fat32_large_clusters` formats, mounts and uses sparse 4, 16,
20 and 64 GiB disks (4 to 64 KiB clusters) and checks the result with its own
reader of the format; its scratch is a 4 KiB heap block, so ASan traps any
overrun. `test_fat32_geometry` walks `NextClusterPiece` over every sector and
cluster size. `tools/test/installer-uefi-boot-smoke.sh` installs to a sparse
20 GiB disk.

## Runs: one command for adjacent clusters

File data goes through a `StagingBuffer` (`fat32_internal.h`): the 4 KiB scratch
for a transfer that fits, else one heap block of up to 64 KiB (`kRunBytes`) for
the length of the call. A run is at most `kMaxRunClusters` (16384) clusters, so
it stays below 4 GiB, which the 32-bit byte count of a piece requires. Caller memory is never handed to a block driver: it may
be outside the direct map, and an odd address is not a valid DMA address
everywhere. When the heap is full the scratch is used again: more commands, the
same result.

**Reads.** `ReadChain` (`fat32_read.cpp`) is the one loop behind the three read
calls. `ChainRunLength` extends a run while the next link is the adjacent
cluster; every link is still checked by `ReadFatLink`, so a damaged chain is
caught at the same cluster as before. A contiguous 1 MiB file is 16 data
commands plus one per FAT window (4 KiB clusters: 1024 links); it was 256 plus
one per FAT sector. A small `Fat32ReadAt` still transfers only the sectors that
hold the bytes. `Fat32ReadFileStream` keeps its callback contract: at most one
cluster and 4 KiB per call, and the callback may use the volume.

| Read commands for 1 MiB, contiguous | 512 B clusters | 4 KiB | 16 KiB | 64 KiB |
|---|---|---|---|---|
| before | 2065 | 259 | 257 | 257 |
| now | 19 | 17 | 17 | 17 |

(`Fat32ReadAt` with a cold FAT cache; `Fat32ReadFile` adds one for the directory
record.) Host test: `test_fat32_read_runs` counts the commands and compares
fragmented, damaged and unreadable files with a model, with and without heap.

**Writes.** `StoreRun` writes one run and reads only the edge sectors that keep
old bytes. New clusters come from `Fat32BuildChain` (`fat32_write.cpp`), used by
create, append, write past the end and growing truncate. Per round of up to 32
free runs it (1) finds them (`FindFreeExtents`), (2) writes the data into the
clusters while they are still free, and zeros behind it in the last one, and
(3) marks and links them (`WriteFatExtents`: one read and one write per group of
adjacent FAT sectors and FAT copy). Until the caller links it, nothing leads to
the chain.

`AppendAtLoc` finds the end of the file by its size, not by the last cluster: a
power cut between link and size leaves clusters behind the end, and the next
append uses them. A growing truncate is one append of zeros. So an append, a
growing truncate or a create on a full disk changes nothing.

| Commands for 1 MiB, contiguous (reads and writes) | 512 B clusters | 4 KiB | 16 KiB | 64 KiB |
|---|---|---|---|---|
| append before | 22537 | 2825 | 1097 | 665 |
| append now | 43 | 33 | 33 | 33 |
| create before | 22530 | 2818 | 1090 | 658 |
| create now | 37 | 27 | 27 | 27 |

Taking a failed create or append back (`FreeClusterChain`) frees whole runs and
reaches every cluster it took; what a device error leaves allocated is reported
and keeps the volume dirty.

GAP: `Fat32ReleaseChain` (delete, shrink) still frees one cluster at a time (four
commands each) and stops after 65536; the rest leaks with a warning and the
volume stays dirty. Files over 65536 clusters cannot be appended to for that
reason.

Host test: `test_fat32_batched_append` counts the commands, cuts the power
after every write of ten kinds of growth, fails every write and flush once, and
grows the file again after each. With a barrier taken out it fails.

## Geometry Validation & Foreign-FAT Read-Only Interop Mount

Every FAT32 volume-building and I/O path validates BPB geometry through the
freestanding `ValidateGeometry` predicate in
[`kernel/fs/fat32_geometry.h`](../../kernel/fs/fat32_geometry.h):

- `bytes_per_sector` is a power of two in `[512, 4096]` (`kMaxSectorBytes`) and matches the underlying block device's native sector size.
- `sectors_per_cluster` is a nonzero power of two and `bytes_per_sector * sectors_per_cluster <= 65536` (`kMaxClusterBytes`, checked in 64-bit arithmetic to prevent 32-bit wraparound). See [Cluster size](#cluster-size).
- `reserved_sectors >= 1`, `num_fats >= 1`, `fat_size_sectors >= 1`, `root_cluster >= 2`.
- `reserved_sectors + num_fats * fat_size_sectors` fits in `u32` (`ComputeDataStartSector`) and equals `data_start_sector`.
- `total_sectors >= data_start_sector` (prevents `u32` underflow in cluster-count math).

Boot auto-adoption (`Fat32Probe`) remains strictly **inert-by-default**: only
volumes carrying both DuetOS ownership markers (`kDuetOsVolumeId` +
`kDuetOsVolumeLabel`, verified via `Fat32VolumeIsDuetOsOwned`) are registered as
writable volumes and added to `BlockOwnedRegionAdd`.

The two markers live on the media, so a disk that copies them passes the first
factor alone. The out-of-band second factor is `Fat32OwnedRegistry*`
(`fat32.h`): a collision-free 64-entry RAM-only table keyed by `(block_handle,
device_generation)`. On kernel boot, `Fat32ProbeAllBlockDevices` wires
`BlockDeviceGeneration`, seeds eligible fixed non-USB, non-RAM DuetOS volumes
adopted during the initial boot pass, and enables
`Fat32OwnedRegistrySetEnforced(true)` permanently (`Fat32Format` also registers
freshly formatted handles). Late-attached or removable USB devices carrying
forged DuetOS BPB markers are therefore rejected as foreign unless explicitly
mounted read-only via `Fat32MountForeignReadOnly`. `ProbeImpl` also constrains
`BlockOwnedRegionAdd` to the BPB-declared `v.total_sectors`, and every FAT32
read/write loop rejects clusters outside `[2, data_clusters + 2)`.

`Fat32ReadFile` re-resolves an entry that carries a slot identity
(`slot_pos != 0`) under its own volume-guard hold and reads the live chain and
size, so a snapshot whose file was deleted and whose clusters were reused fails
with -1 instead of returning another file's bytes.

A cache of file bytes outside the driver registers
`Fat32RegisterFileChangedHook`. The hook runs under the volume's lock, in the
hold that does the change, with the mount incarnation and the slot position (0
= any file of the mount) for every write, append, truncate, create, delete and
rename. Slot and generation alone do not show a write in place or a truncate,
and the driver does not update write times. The one user is the side-by-side
DLL cache; a write that bypasses the driver (raw block access) is not reported.

For deliberate interop reads of foreign media (Windows ESP, Linux FAT, USB
sticks), use the explicit opt-in read-only helpers:
`Fat32MountForeignReadOnly(block_handle, &idx)` or
`VfsMountForeignFat32ReadOnly(mount_point, block_handle, &idx)`. The shell
reaches the latter (and the exFAT twin) through the admin-only
`mount -t fat32|exfat <block-handle> <mount-point>`, which has no read-write
option; `mount -u <mount-point>` detaches it and gives back its claim on the
volume (`kernel/shell/shell_netfs_mount.cpp`). The shell knows its mounts by
`mount_seq`: when `install --replace` took one away, the next `mount -t` or
`mount -u` drops the row, and the path belongs to whoever mounted there since.
Both helpers:

1. Run full `ValidateGeometry` before touching the FAT or directory chains.
2. Always register at a volume slot `>= 1` (**never slot 0**, even when no DuetOS-owned volume is present), so `Fat32Volume(0)` and boot persistence sinks can never target a foreign partition.
3. Mark `Volume::read_only = true` (and `MountEntry::read_only = true`), causing every FAT32 write, create, delete, truncate, mkdir, rmdir, rename, replace, and TRIM entry point to refuse immediately.
4. Never call `BlockOwnedRegionAdd`, keeping the block-layer owned-write chokepoint closed on the foreign partition.

A device that is already mounted read-only is adopted, not mounted twice. Each successful `Fat32MountForeignReadOnly` takes one claim on the volume, counted under the mount guard; `Fat32ReleaseForeignVolume(index, incarnation)` gives one back and the last one forgets the volume. A `VfsMountForeign*ReadOnly` whose mount-table step fails and `mount -u` both release exactly their own claim, so neither can take the volume from another mount of the same handle. A volume that `Fat32Probe` handed out too (a write-protected DuetOS disk) stays. The exFAT twin is `ExfatReleaseForeignVolume(index, epoch)`.

## Known Limits / GAPs

- **In-place + offset-write + append + create + delete + rename write paths
  shipped** — `Fat32WriteInPlace`, `Fat32AppendAtPath`,
  `Fat32WriteAtPath`, `Fat32CreateAtPath`, `Fat32DeleteAtPath` (files only: a
  directory is refused), `Fat32RenameAtPath` (files), `Fat32RenameDirAtPath`
  (folders, see [Folder rename](#folder-rename-and-move)), exercised by Notes / Files / Screenshot /
  session restore. `Fat32WriteAtPath` may extend the cluster chain but
  rejects sparse writes (`offset > current size`). Every write computes
  its end with subtraction-first checked arithmetic and rejects anything
  beyond FAT32's 32-bit file-size ceiling before allocating or patching
  metadata.
- **Identity writes extend under one lock hold** - `Fat32WriteAtSlot` resolves the live size and does the zero-extend (`ExtendWithHole`, cursor writes), the in-file overwrite and the append (`ExtendNoHole`, positional writes) or a clipped overwrite (`InPlaceClip`, mmap writeback) under ONE volume-lock hold, so a truncate by another holder between a caller's size snapshot and the write cannot turn into EIO (`Fat32WriteInPlace` on a stale snapshot still fails with -1). A write past the end that fails takes its zero-extension back, and so does a grow that runs out of space, so a failed call leaves the size as it was (unless the disk refuses that write too). Win32 route writes, Linux mmap writeback and `copy_file_range` use it. GAP: Linux `write(2)`/`pwrite(2)` (`syscall_io.cpp`) still composes these steps in separate holds (ledger FL-65). GAP: clusters leaked by an unknown-status failed write are not reclaimed online (`Fat32LeakUnpublished`, ledger FL-64).
- **Windowed listings re-prove the directory in the same hold** - `Fat32ListDirWindowAtSlot` checks that the directory incarnation (`slot_pos`, `slot_gen`) still resolves to a directory with the expected first cluster (the root: that the volume index still holds the same `block_handle`) and walks the window under ONE volume-lock hold, so an rmdir followed by cluster reuse can never be listed as the directory. `DirSnapshotOpen` windows use it (`wiki/filesystem/VFS.md`). Host test: `test_fat32_dir_chain_bound`.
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
- **Selection trusts the volume's own record** until sealing slice 4. A
  forged record on a GPT stick needs a GPT entry with the system
  partition's GUID; on non-GPT media a copied `SYSVOL.DAT` suffices (see
  [System-volume selection](#system-volume-selection-install-record)). A Linux caller refused by the reserved-path gate sees the mutator's
  generic errno (`ENOENT` / `EIO`), not `EACCES`, unless the
  persistence detector runs in Deny mode.
- **No POSIX mode or owner.** FAT32 has no field for permission bits or an
  owner, so Linux `chmod` / `fchmod` / `fchmodat(2)` and the `chown` family
  succeed and change nothing (`ResolveModelessFatForMutation` /
  `ModelessFatFd` in `kernel/subsystems/linux/syscall_fs_mut.cpp`), like
  Linux vfat mounted with `quiet`: `install -m755`, `cp -p`, pip script
  installs and tar run as root treat an error there as fatal. `stat` keeps
  reporting 0644 (files) / 0755 (directories) and owner 0:0. A read-only
  volume or mount answers `EROFS`; the target must exist and `kCapFsWrite`
  is still required. The rule applies only when the `stat` answer itself
  came from FAT32 (`StatIsFat32Node`: st_dev / st_ino of the mapped volume's
  entry or of the legacy `/disk/0` entry), so `/dev/null`, `/proc/...`,
  cgroup files, a `/proc/self/fd/N` link and ramfs nodes keep the `EPERM`
  rule even when volume 0 holds a file of the same name. Host test:
  `test_w3u_bd_fs_metadata` (`TestFatChmodChownQuiet`, `TestQuietIsFatOnly`).
- **No FAT16 / FAT12 fallback.** FAT32 only.
- **exFAT lives in [`kernel/fs/exfat.{h,cpp}`](../../kernel/fs/exfat.h)**
  as a sibling backend, mounted read-only with subdirectory lookup.
  See the [exFAT page](exFAT.md) for that backend's scope and limits.
- **Cross-volume rename rejected** by `Fat32RenameAtPath` and the
  file-route layer — the operation has no atomic primitive within
  one volume's FAT, so cross-volume rename would require copy +
  delete with rollback. Same volume rename is fully supported.

## Durability and TRIM

`Fat32Sync(volume)` routes `BlockDeviceFlush` through to the
underlying NVMe/AHCI/virtio-blk backend so a successful return
means metadata is on non-volatile media, not just in the
controller's volatile write cache. A device reporting
`kBlockFlushUnsupported` is treated as success only because no barrier can
be issued; its completed writes may still sit in a volatile cache (virtio 1.2
§5.2.6), so durability and crash ordering are not guaranteed.
`Fat32SyncStatus` reports `NoBarrier`.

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
| Append / extend | data, then marks and links of the new chain ; F (skipped when the tail and all new clusters share a FAT sector) -> link from the tail ; F -> size. Empty file: chain ; F -> first cluster and size in one write | old or new file |
| Delete | W record 0xE5 -> F -> FAT zeros -> F -> discard | intact file, or gone + leak |
| Truncate to 0 | W record (first 0, size 0) -> F -> zeros -> F -> discard | old, or empty + leak |
| Shrink | W size -> F -> W FAT[last kept] = EOC -> F -> zeros -> F -> discard | old, new, or new + leak |
| Rename | W plant dst -> F (skipped when both records share a sector) -> W src 0xE5 -> F | src, both (twin), or dst |
| Folder rename / move | W new record -> F -> W `..` -> F -> W old record 0xE5 -> F (`..` only for a new parent) | old, both (settled at the next mount), or new |
| Rename over | delete dst (above) -> rename | as above, never neither |
| Mkdir / dir growth | zeroed cluster + EOC -> F -> record / link | |

A file delete (`Fat32DeleteAtPath`, `Fat32DeleteAtPathIf`,
`Fat32DeleteInRoot`) refuses a directory, empty or not; only
`Fat32RmdirAtPath` removes one, after its empty check under the same guard
hold. Linux `unlink` then answers `EISDIR` and Win32 `DeleteFile`
`ERROR_ACCESS_DENIED`.

Measured flushes per operation (host test `TestFlushCountsPerOp`, no discard
/ discard): create 1, append 1, shrink 3/4, truncate-to-0 2/3, rename 2,
delete 2/3, the volume's first mutation of a mount +1, a privileged
`fs.write` replace about 7.

`Fat32ReleaseChain` is the only path that returns a published chain to the
pool; `FreeClusterChain` is only the rollback free for clusters that no
issued write ever referenced. A failed write may still reach the media (a
timeout), so when the write that would publish a chain (record, size, FAT
link) fails, the chain is leaked with a WARN (`Fat32LeakUnpublished`), never
freed. A failed flush WARNs and latches the volume's
**frees-inhibited** flag until the next mount: every later release leaks
(WARN) instead of freeing, so an unordered write can never alias two files.
A device with no flush support has no barrier at all: operations proceed in
issue order with one WARN per mount ("no flush support; crash ordering not
guaranteed") and frees are not inhibited.

### Folder rename and move

`Fat32RenameDirAtPath` moves one directory record, so a folder of any size
takes 4 sector writes (host test, 100 to 1,000 files; copy-and-delete took 826
writes for 100 files and refused 128 or more). First cluster, times and
attributes stay, files open inside stay open, and `..` follows a new parent.

While both records exist, `..` says which one is current, because it is
rewritten only after the new record is durable and before the old one goes. No
state needs `..` repaired. A name that differs in letter case only is rewritten
inside its own slots in one sector write; when the new spelling needs more or
fewer slots it is an ordinary rename.

Refused before anything is written: the volume root, an existing destination, a
destination inside the folder (compared by record, not by name; a folder on the
destination path that is missing or cannot be read counts as inside), reserved
paths, a folder in the shared table, and, for a new parent, a folder whose `.`
or `..` record is damaged. When a write fails the old name is put back. If the
device fails that as well, both records may stay: the volume then turns
read-only and stays dirty (`Fat32LatchShared`), because deleting "one of the
two folders" would empty the other, and the next mount settles it.

`Fat32RenameAtPath` still refuses a folder. It backs the Linux and Win32
rename calls, which check only the two paths they are given; moving a prepared
folder would carry entries past the canary and persistence checks. Files goes
through `trash::DirMove`, which checks every entry first. GAP: Linux and Win32
folder renames on FAT32 fail until those callers check the whole tree.

Every call that changes the entry at a path takes at most 255 bytes for the
folder part (`kParentPathCap`); lookups take any length. `trash::DirMove` and
`DirCopy` therefore refuse a destination where an entry would end up under a
longer folder path: it would show, but could not be written or deleted.

Host test: `test_fat32_dir_move` (power cut and device error at every write,
and again during the repair at the next mount).

### Dirty flag and mount-time scan

Before its first metadata write each
mount clears the FAT[1] clean-shutdown bit (bit 27, both FAT copies) and
flushes. Only a mount that FOUND the volume clean sets the bit again at
unmount or shutdown, and only if nothing leaked, the shared table is empty and
frees were never inhibited (`Fat32MarkClean`). A volume found dirty stays dirty until an fsck
(chkdsk / fsck.fat) clears the bit: the scan below repairs torn renames only
(first clusters - a shared tail is invisible to it) and never certifies the
volume. A leak after a failed write (`Fat32LeakUnpublished`) or a release
that stops early also keeps the volume dirty and fires the fsck probe; a
failed trailing flush latches frees-inhibited (same effect).

**Reboot and power-off.** `Fat32FreezeForShutdown`, the `fat32-clean`
[shutdown hook](../drivers/Power-Management.md#shutdown-preparation-storage-flush),
runs after the session and log files are written and before a controller goes
offline. Per writable volume, under its lock: free the chains of files that
were unlinked while open, flush (also when only file data was overwritten in
place, or when the volume has to stay dirty), set the clean bit, flush, turn the
volume read-only. The read-only step is what keeps the mark true: the 1 Hz log drain
and running programs do not stop for a shutdown, and `VolumeBlockWrite` refuses
even a writer that had already passed its own check. A volume whose lock is not
free within 2 s stays marked dirty. Serial line:
`[shutdown] fat32-clean clean=N dirty=N busy=N`. A device without flush support
is marked clean in issue order only (no barrier exists). Until 2026-12 no
shutdown set the bit, so every volume was permanently dirty after its first
boot. S3 / S0ix does not run this hook. Host test: `test_fat32_clean_shutdown`
(real hooks and driver; a power cut after every write leaves the volume marked
dirty, or marked clean and complete).

A volume stopped this way, or by a folder move that could not be finished, is
still the mount of its disk (`Volume::mounted_read_only` stays false): another
probe returns it instead of mounting the disk twice, and the foreign-mount calls
do not take it for theirs. `Fat32Format` ends a writable mount of its device
first: the new file system starts out marked clean, and the old mount, which had
already cleared the bit, would never clear it again.

`Fat32Probe` on a writable volume whose bit is clear WARNs ("not cleanly
unmounted; repairing torn renames only - run chkdsk/fsck") and runs
`Fat32ReconcileSharedChains`, an exact first-cluster scan with no
allocation, charged to one per-mount I/O budget (2 Mi directory-sector
reads + FAT hops, about 1 GiB of directory data). A counting walk first
finds the 2^20-cluster windows holding two or more first clusters (and
flags records naming a cluster outside the volume: "needs fsck"); only
those windows are scanned, over a static 128 KiB bitmap (one bit per
cluster). Per window, pass 1 collects the 64 smallest repeated first
clusters, pass 2 resolves that batch (distinct owners by record address,
plus the first two records), and the window is walked again past the batch
while repeats were dropped. Tree walks are iterative (depth 128, cycle =
a directory that is its own ancestor), queue 32 subdirectories per
directory walk (a directory is re-read once per 32 children, not once per
child), and read every directory up to the 2 MiB FAT32 maximum. A
directory reached through two records is walked twice; its records are
deduplicated by address, so they never look like twins. Exactly two
distinct regular-file records with equal first cluster, size and
attributes are a torn rename: the second-encountered record is retired
without freeing, then a flush. Exactly two directory records with equal
attributes are a folder move cut short when one of them lies in the
directory that the folder's `..` names: the other one is retired
("interrupted folder move settled"). Anything else (3+ owners, mismatched
size or attributes, a folder whose `..` names neither place) drops nothing:
the chain goes into the
volume's shared table (32 rows) and is never freed, truncated or appended,
and the mount WARNs "needs fsck" and fires the (reused)
`kStorageDeviceGone` probe; when the table overflows, frees are inhibited
and the scan stops. A scan that cannot finish (I/O error, malformed or
cyclic directory, exhausted budget - e.g. a crafted cross-linked
directory DAG) inhibits frees for that mount (WARN + probe); the next
mount scans again. The probe refuses a BPB claiming more than 0x0FFFFFF5
data clusters (`GeometryStatus::TooManyClusters`: cluster numbers are
28-bit), dirent first clusters are masked to 28 bits, and the scan fails
closed (incomplete) on any first cluster past its 256 windows. Clusters past
the BPB-declared volume (but possibly still on the device) are never read
as directory or file data (`ClusterPieceAt`, the scan's walk: incomplete), and
a FAT entry past the first FAT copy is never read (a chain walk reports
it as an I/O error, see [Cluster Walking](#cluster-walking)). A rename whose source and destination share a chain
but differ is refused. Whether Windows / Linux honour the clean bit is
unverified. Host test: `test_fat32_mount_scan_w2f2` (5 GiB sparse
volume, 12,000 files, 6,000 pairs 2^20 clusters apart, 100 twins, a
directory named twice, a 2^40-path DAG).

GAPs: cross-links in the middle of a chain need a per-cluster ownership map
(the scan compares first clusters only); leaked clusters stay allocated
until an fsck pass exists (there is no orphan registry); the scan is
O(tree x windows) after every unclean shutdown; a twin retired at mount can
leave the trash index naming the retired record; a volume once found dirty
is rescanned at every mount until an external fsck clears its bit.

## Related Pages

- [VFS](VFS.md)
- [exFAT](exFAT.md) — sibling backend for ≥ 32 GiB volumes.
- [Mount Registry](Mount-Registry.md) — FAT32 is wired into the per-FsType vtable.
- [Storage (NVMe + AHCI)](../drivers/Storage.md)
- [GPT](GPT.md) — partition discovery
