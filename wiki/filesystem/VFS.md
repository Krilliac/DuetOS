# VFS

> **Audience:** FS authors, kernel hackers
>
> **Execution context:** Kernel — process context for path resolution
>
> **Maturity:** v0 with per-process root + `..` rejected

## Overview

The DuetOS VFS routes path operations through a single namespace. Each
process holds a `Process::root` pointer into the VFS tree. The VFS
walker and native / Win32 file calls take root-relative paths and reject
`..` (allowing it would break any jail whose root is embedded inside a
larger tree). The Linux ABI keeps a per-process cwd and resolves relative
paths and `..` inside the process root before calling the walker. There
is no ambient global root.

## Files

- `kernel/fs/vfs.{h,cpp}` — VFS API + path walker
- `kernel/fs/ramfs.{h,cpp}` — in-memory tree used as boot root + jails
- `kernel/fs/tmpfs.{h,cpp}` — the kernel shell's private `/tmp` table
  (tmpfs) and RamVol, the writable RAM volume at `/run` and `/tmp`
- `kernel/fs/mount.{h,cpp}` — mount registry + per-FsType lookup vtable
- `kernel/fs/file_route.{h,cpp}` — syscall-path routing layer used
  by `kernel/subsystems/win32/` and `kernel/subsystems/linux/` (see
  [Syscall Path Routing](#syscall-path-routing))
- `kernel/fs/<backend>.{h,cpp}` — FAT32, ext4, exFAT, NTFS, DuetFS, GPT

## Path Resolution

```
[ Process::root ]                  per-process VFS jail
        |
[ VFS path walker ]                kernel/fs/vfs.cpp
        |
[ FS backend lookup ]              ramfs / fat32 / ext4 / ntfs
        |
[ Storage driver ]                 NVMe / AHCI
```

A process with `CapSetEmpty` and a one-file ramfs subtree as its root
cannot name `/etc/version` even if the global VFS contains it. The
boot-time VFS self-test asserts this (on a regression it prints
`[fs/vfs-selftest] FAIL ...` and panics).

Non-ramfs per-process namespace roots and global root pivoting are live
(`ProcessSetVfsRoot`, `VfsResolveFromNode`, `VfsResolveForProcess`,
`VfsMapPathFromNode`, `VfsMapPathForProcess`, `VfsPivotGlobalRoot`) with strict
jail and symlink containment across `mount`, `vfs`, `file_route`, `dir_snapshot`,
`syscall`, `linux`, and `spawn` (pinned by `tests/host/test_vfs_stage6_wave14.cpp`).

Ramfs component lookups go through a 128-slot direct-mapped **dentry
cache** keyed on `(parent, name)`. Both resolved *and* not-found
results are memoized — negative caching kills the repeated-absent-name
probe storm (loader / DLL-search / shell-completion) that otherwise
re-pays an O(children) linear scan every call. The built-in trees are
immutable. `/scratch` is a small writable directory (32 files, 64-byte
names, 512 bytes each) used by kernel code. Every create, unlink or
teardown bumps `RamfsGeneration()`, and the dentry cache flushes itself
when the number changes.

## Syscall Path Routing

`kernel/fs/file_route.{h,cpp}` is the routing layer the syscall
dispatcher (Win32 + Linux ABIs) calls so `SYS_FILE_OPEN / READ /
WRITE / STAT` stay generic. It:

- **Routes by prefix.** Paths under `/bin/` resolve to the embedded
  ramfs (binaries baked into the kernel image at build time);
  everything else routes to the active mount at the longest
  matching prefix. Win32 and native opens reach FAT32 / DuetFS / NTFS /
  RamVol / ramfs. exFAT and ext4 are readable from the Linux ABI and the
  kernel shell only. No production code mounts an ext4 or NTFS volume.
- **Normalises before any FS sees the path.** Leading-`/`
  enforcement and `..`-escape rejection happen here, so a guest
  binary can't climb out of its mount via `..` regardless of which
  backend serves the path.
- **Routes named-pipe handles.** A handle backed by a named pipe
  (`named_pipe_registry_slot >= 0`) is dispatched to the IPC
  named-pipe layer (`ipc/named_pipes.h`) on close rather than to a
  block-device backend.

## Backends

| Backend | Path | Status |
|---------|------|--------|
| ramfs | `kernel/fs/ramfs.{h,cpp}` | Read-only constinit tree + mutable `/proc` snapshots + small writable `/scratch` |
| tmpfs | `kernel/fs/tmpfs.{h,cpp}` | Kernel-shell private `/tmp` (flat, 16 slots × 512 B) |
| RamVol | `kernel/fs/tmpfs.{h,cpp}` | Writable RAM volume at `/run` and `/tmp` |
| FAT32 | `kernel/fs/fat32.{h,cpp}` + `fat32_*.cpp` | Read + write (in-place / append / create / delete / rename); LFN-validated |
| exFAT | `kernel/fs/exfat.{h,cpp}` + `exfat_rust/` | Mounted read-only at `/disk/exfat<N>`; subdirectory paths resolve. The driver also has root and subdirectory write functions, but nothing outside the driver and its tests calls them |
| ext4 | `kernel/fs/ext4.{h,cpp}` + `ext4_rust/` | Read; HTree + multi-depth extents. The driver has ownership-gated write functions, used only by self-tests and host tests; every ABI sees these volumes read-only |
| NTFS | `kernel/fs/ntfs.{h,cpp}` + `ntfs_rust/` | Read + ownership-gated scoped write on DuetOS-owned volumes (`kDuetOsVolumeSerial`, foreign strictly read-only); `$I30` B-tree, multi-run/sparse `$DATA`, `$LogFile` commit journal |
| DuetFS | `kernel/fs/duetfs.{h,cpp}` + `duetfs/` | Native Rust FS; v9, multi-block CRCs (128 MiB), journaled CoW, `DEXT`/`DDIR`, AES-XTS + Argon2id, LZ4, snapshots, `root=duetfs` boot pivot |
| GPT | `kernel/fs/gpt.{h,cpp}` | Partition discovery |

## Directory Snapshots

`kernel/fs/dir_snapshot.{h,cpp}` backs Win32 `FindFirstFile` /
`NtQueryDirectoryFile` (`SYS_DIR_OPEN`) and Linux `open(O_DIRECTORY)` +
`getdents64`. Opening a directory copies its entries into a per-process
slot (`Process::win32_dirs`), so a walk is stable against concurrent
mutation. `FillNode` dispatches every `VfsBackend` through a `switch`
with no `default` (a new backend is a `-Wswitch` build error): FAT32,
ramfs, RamVol, DuetFS, NTFS, ext4 (`Ext4ListDir`), exFAT
(`ExfatListDir`), and SMB2 / NFSv3 (`VfsListDir`).

`DirSnapshotCollect` (`dir_snapshot_core.h`, host-tested in
`tests/host/test_dir_snapshot.cpp`) starts each fill at 256 slots and
re-reads with twice the capacity while the backend fills the buffer, so a
listing is always one complete pass. A directory with more than
`kDirSnapshotEntryMax` (4096) entries fails the open with a WARN instead
of ending early at a normal end-of-directory (`// GAP:` — those backends have
no cursor to refill from).

A FAT32 directory opened through `DirSnapshotOpen` (the `/disk/N/` route and a
resolved FAT32 node) is **windowed** instead: the slot holds one window of up to
256 entries plus a cursor (the raw 32-byte record ordinal that follows it, FAT
never compacts a directory). `DirSnapshotPeek` / `DirSnapshotNext` refill a
drained window through `Fat32ListDirWindowAtSlot` with no `win32_file_lock`
held and install it only if the slot is the same incarnation (`epoch`, never
reset), still holds the drained window and still waits at the same cursor
(`DirSnapshotSlotInstallWindow`); `Rewind` restarts at record 0. Every window
(the first one at open too) re-proves the directory by its slot identity inside
the same FAT32 volume-lock hold as the walk, so an rmdir'ed directory is never
listed from reused clusters. Entries created or deleted between windows
may or may not appear (POSIX readdir permits it). The root directory has no slot,
so its cursor carries the volume's `mount_incarnation`, checked in that same hold:
a refill after the volume was forgotten and the index reused fails.

Linux dirfds (`OpenDirSnapshotFd`) open through `DirSnapshotOpenFull` instead, or
`DirSnapshotOpenFullNode` when the open has already found the FAT32 directory
(that entry is listed; its path is not looked up a second time):
`getdents` / `getdents64` read `win32_dirs[slot].entries` directly with a `d_off`
of `next_index + 1` and never refill, so they need the whole directory in one
array. GAP: that path keeps the 4096-entry cap (a larger FAT32 directory fails
the open), as does every `DirSnapshotCollectNode` caller; they no longer
truncate silently at 64 clusters (ledger FL-66, Roadmap "FAT32 - directory
listing caps").

## Network Filesystem Backends (SMB2, NFSv3)

`VfsBackend::Smb2` and `VfsBackend::Nfs3` dispatch to the VFS-facing
helpers in `kernel/net/smb2.cpp` ([SMB2 Client](../networking/SMB2-Client.md))
and `kernel/net/nfs.cpp`. Both follow the same rules:

- Reads and writes go in 32 KiB chunks. A chunk that fails after earlier
  chunks moved gives a short result (the bytes that moved); -1 only when
  nothing moved. `VfsWriteNode` commits `offset + rc` to quota for any
  `rc >= 0` through the shared `VfsQuotaIsEnforced` / `VfsQuotaLockForWrite` /
  `VfsQuotaReserveLocked` / `VfsQuotaFinishWrite` / `VfsQuotaWriteGuard`
  helpers (per-volume `g_vfs_quota_locks` buckets serialize enforced
  live-size read -> reserve -> mutate -> commit; lock order:
  `position_lock -> g_linux_append_mutex -> g_vfs_quota_locks[slot] -> leaf`).
  Wired into Linux `WriteRegularAcquired` (RamVol, DuetFS, FAT32),
  `OpenCanonicalPath` `O_TRUNC` (RamVol), `DoTruncate` (RamVol), `DoFallocate`
  (RamVol, FAT32), and `DoFtruncate` (RamVol, DuetFS, FAT32); returning
  `-EDQUOT` / `-ENOSPC` on pre-write rejection, failing closed (`-EIO`) if
  `duetfs_node_size` fails while quota is enforced, aborting on backend error,
  logging non-`Ok` commit/abort statuses via `KLOG_WARN_V`, and releasing
  blocks on short write or shrink. Pinned FAT32 fds (`vfs_object != 0`) never
  fall back to `Fat32LookupPath` on a retired slot (`-ENOENT`).
  Provisioning, the other hooks and their limits are in
  [Disk quotas](#disk-quotas).
- NFS writes ask for `FILE_SYNC` and count a chunk only when the reply's
  `committed` is `FILE_SYNC` (RFC 1813 3.3.7 requires it); an `UNSTABLE` or
  `DATA_SYNC` reply ends the write there.
- A TCP NFS mount recovers by itself (`nfs_transport.cpp`). A call that loses
  its connection connects again; all its connects and the waits between them
  share one timeout window (2 s), also when the server does not answer at all
  (powered off, unreachable). Address resolution of a host that left the local
  network can add up to 0.6 s. If the server is still away the call fails and a
  later call connects again. After a failed connect, calls fail at once for 1 s
  or four times as long as that connect took, whichever is longer, so callers
  that keep using a dead mount spend at most a fifth of the time blocked and the
  mount is back within about 10 s of the server. A `mount -u` or a pending kill
  of the caller ends the retries at the next attempt. A session its owner closed
  (`mount -u`) is never opened again. Opening a session still waits up to 10 s.
- Directory streams page until the server's end marker (`STATUS_NO_MORE_FILES`,
  READDIRPLUS `eof`). A listing the server does not end returns -1 instead
  of a truncated listing (`kernel/net/netfs_list_guard.h`): a third reply that
  holds only `.` / `..`, a READDIRPLUS cookie that comes round again, 60 s in
  total, 65536 pages, a pending kill of the caller, or an unregister.
- An unregister (`mount -u`) marks the slot as going away, waits for the call
  in flight and removes it. New calls fail at once and a running listing stops
  after its current RPC. GAP: a file read or write in flight finishes all its
  chunks first.
- Each mount slot has a sleeping lock held across the whole call. A second
  call on a busy mount waits; it fails only if the mount is gone or is
  read-only for a mutation. Calls on different mounts run in parallel,
  each with its own wire buffer. Task context only.
- Mount handles are opaque and generation-tagged on both backends. NFS handles
  are `(gen << 3) | (slot + 1)`, as SMB2 handles are, with a per-slot generation
  above the slot bits. A handle kept past unmount, such as an open file's
  `VfsNode`, fails closed after `mount -u` and a new mount reuse the slot: it
  resolves to nothing rather than to the new mount.

Win32 `CreateFile` cannot open a file on an SMB2 or NFSv3 mount: the
file router has no arm for either backend.

Host tests: `tests/host/test_smb2_vfs_io_lg.cpp`,
`tests/host/test_nfs_vfs_io_lg.cpp`.

## File Handles

Every Win32-PE-side `FILE*` from `ucrtbase` wraps a `FILE*` struct
around a real opaque kernel handle (low tag `0x100..0x10F`, non-zero
generation in bits 12..30) and routes through
`SYS_FILE_OPEN / READ / SEEK / CLOSE`. `stdin` / `stdout` / `stderr`
are preallocated with synthetic handles; `fwrite` / `fputs` route to
`SYS_WRITE(fd=1)`.

Win32 handle semantics in `file_route.cpp` (deep pass, 2026-12-13):

- **EOF and size come from the live file**, not from a size cached in
  the handle: a reader parked at EOF reads bytes another handle (or a
  Linux fd) appended. Reads let each backend clamp to its live end;
  seek-from-end and `GetFileSizeEx` re-read the FAT32 directory record,
  NTFS MFT record, exFAT directory entry, or DuetFS node (`duetfs_node_size`; RamVol and ramfs are
  always live).
- **Writes past EOF extend without ever shrinking; positional writes past
  live EOF refuse.** Sequential cursor writes after `SetFilePointerEx`
  past EOF zero-extend safely: NTFS lets `NtfsWriteFile` extend and
  zero-fill under the driver lock (no pre-truncate to the cursor from a
  stale size) and report the size it found there (`out_size_before`),
  which decides the page-cache zero note for the old tail; FAT32 re-reads
  the live size and zero-extends under one hold of the volume lock
  (`Fat32WriteAtSlot` reports `size_before` the same way). `// GAP:` the
  note runs after the backend lock drops, so a grow through another handle
  landing in that window can be zeroed in the page cache (never on disk)
  until the page cache gains a grow-only size note. Positional writes (`SYS_FILE_WRITE_AT` /
  `WriteAtForProcess`) whose start exceeds the live EOF are refused
  (no zero-filled holes; pinned by
  `tools/test/test-positional-file-io-contract.py`).
- **`SetFilePointerEx` past EOF is legal** (the next write zero-fills the
  gap); a result below 0 or above `INT64_MAX` fails and leaves the cursor
  unchanged (`ERROR_NEGATIVE_SEEK`).
- **`SetEndOfFile`** resizes NTFS, FAT32, RamVol and DuetFS handles.
- **`SYS_FILE_CREATE` is create-new on every backend**: an existing RamVol
  name fails and is left untouched, and a failed create rolls back only
  the node it created. RamVol uses
  `RamVolCreateExclusive`, one lock hold for the check and the create.
- **Inherited handles start at the parent's position.** `// GAP:` the
  position is copied, not shared (Windows shares one file-object offset).
- **Seeking a pipe handle** reports position 0 and leaves it alone (a pipe
  is a non-seeking device; its I/O ignores the cursor).
- **Boot self-tests** cover these through the routing API:
  `[fs/route-selftest] fat32 handle semantics` (four handles on
  `/disk/0/HELLO.TXT`; runs under emulation too, skipped only with
  `no-disk-write=1`), `[fs/route-duetfs-selftest]` (`SetEndOfFile` on
  `/duetfs`), `[fs/route-setmode-selftest]` (`SYS_FILE_SET_MODE` on a
  `/duetfs` file: Ok + readback, a read-only mapping Denied),
  `[fs/route-ramvol-selftest]` and `[fs/route-ntfs-selftest]`.

## Capability Surface

`SYS_FILE_OPEN` checks `kCapFsRead` and `SYS_FILE_UNLINK` checks
`kCapFsWrite` in the handler; `SYS_FILE_WRITE` checks `kCapFsWrite` in
the file router (pipes and PTYs exempt). `SYS_FILE_READ` has no
capability check: an open handle is the authority, so an inherited handle
can be read without `kCapFsRead`. The other file and directory calls
(`SYS_STAT`, `FSTAT`, `CREATE`, `RENAME`, `TRUNCATE`, `WRITE_AT`,
`MKDIR`, `SYS_DIR_*`) are rows in `cap_table.def`, checked by
`SyscallGate`.

A path grant (`Process::path_grants`) makes the folders a launcher opened
visible to a sandboxed app. Reading there still needs `kCapFsRead`. A write
grant replaces `kCapFsWrite`, and only for create, rename, mkdir, unlink,
write and truncate inside its folder; attributes, file times and the Linux
write calls still need the capability. `VfsMapPathForProcess` and
`VfsResolveForProcess` apply it, so every route that maps a process path
honours it. See [Sandboxing](../security/Sandboxing.md#path-grants-what-a-launched-app-sees-of-the-disk).

The gates are in the **syscall layer**, not in `kernel/fs/`'s backends:
the Linux ABI checks `kCapFsWrite` in
`kernel/subsystems/linux/syscall_io.cpp`, `syscall_fs_mut.cpp`, and
`syscall_file.cpp`. The FS backends trust the gate has already run. See
[Capabilities](../security/Capabilities.md).

## Known Limits / GAPs

- **FAT32 growth is bounded, not sparse.** In-place writes, offset
  writes with cluster-chain growth, append, and file
  create/delete/rename are live. At the backend, a write with
  `offset > current_size`, a range beyond the 32-bit FAT file-size
  ceiling, or overflowing `offset + len` rejects with `-1` before
  metadata mutation; a sequential Win32 handle write after seeking past
  EOF zero-extends to the offset first (allocated zeros, not a sparse
  hole), while positional writes (`SYS_FILE_WRITE_AT`) starting past live
  EOF are refused. See [FAT32](FAT32.md).
- **Foreign ext4 and NTFS partitions are strictly read-only.** Scoped
  write support applies only to DuetOS-owned volumes (`kDuetOsVolumeSerial`
  for NTFS; DuetOS-owned journal-free 32-bit volumes for ext4); foreign
  partitions refuse writes with `ErrorCode::PermissionDenied`. Automatic
  VFS-level symlink/reparse-point traversal and NTFS compressed/encrypted
  `$DATA` streams remain out of scope.
- **DuetFS symlinks/hard links live; on FAT32 / ext4 / NTFS they
  are not surfaced.** DuetFS resolves symlinks with cycle detection
  capped at 8 hops.
- **No cache for ordinary reads and writes** between the VFS and the
  backends. File-backed mappings use the page cache
  (`kernel/mm/page_cache.h`), which file writes keep up to date.

## Durability path (2026-05-27)

For "data survives a power cut" semantics the chain is:

```
FAT32 / DuetFS / ext4 commit point
        |
[ BlockDeviceFlush(handle) ]               kernel/fs/.../*.cpp
        |
[ Block layer dispatch ]                   kernel/drivers/storage/block.cpp
        |
[ NVMe Flush 0x00 / AHCI FLUSH CACHE EXT 0xEA / virtio-blk T_FLUSH ]
```

Every backend with a possible volatile write cache (every real
SSD, every QEMU virtio-blk over qcow2/raw) now wires the flush
op. `BlockDeviceFlush` on a backend with `flush == nullptr` is a
deliberate no-op success — only legitimate for the RAM-backed
test device, partition views (which forward to the parent), and
read-only mounts.

`BlockDeviceDiscard` rounds out the SSD-friendly tier:
`Fat32Delete*`/`Fat32Truncate*`/`Fat32ReleaseChain` all hand the
freed-cluster LBAs to the block layer, which dispatches via
NVMe DSM Deallocate / AHCI DSM TRIM / virtio-blk DISCARD. The
`fstrim <volume>` shell command exposes the batch path. Rollback frees
skip the discard; `fstrim` recovers those clusters.

## Related Pages

- [FAT32](FAT32.md), [exFAT](exFAT.md), [ext4](ext4.md),
  [NTFS](NTFS.md), [DuetFS](DuetFS.md)
- [RAM Filesystems (ramfs + tmpfs)](RAM-Filesystems.md)
- [Mount Registry](Mount-Registry.md)
- [Boot Slots](Boot-Slots.md)
- [GPT](GPT.md)
- [Storage (NVMe + AHCI)](../drivers/Storage.md)
- [Capabilities](../security/Capabilities.md)
- [Sandboxing](../security/Sandboxing.md)

## Disk quotas

Off until an administrator enables one on a mount point:
`quota on MOUNT`, `quota set MOUNT UID SOFT-KIB HARD-KIB [SOFT-FILES HARD-FILES]`,
`quota off MOUNT`, `quota` to report. FAT32 and RamVol (`/run` and `/tmp` are
one RamVol) are supported; other backends are refused.

**A quota is per uid, not per signed-in account.** Accounts have no uid of
their own, and a process has one of two:

| UID | Who |
|-----|-----|
| 0 | Programs on the trusted root: system services and what they start |
| 65534 | Programs on the sandbox root: what a user starts from Files, the menus or the Terminal, whichever account is signed in |

The sandbox root shows no mounted volume. A sandboxed program reaches a disk
only through a [path grant](../security/Sandboxing.md#path-grants-what-a-launched-app-sees-of-the-disk):
what it creates, writes or truncates in its data folder (`/APPDATA/<id>` on
volume 0) is charged to uid 65534. So **a limit has an effect on uid 0 and,
on the volume that holds `/APPDATA`, on uid 65534**, where it caps the data
folders of all launched programs of all accounts together. A limit on any
other uid never applies. Kernel tasks (the
desktop's own apps, including Notes, Files and the Terminal's own commands, and
the log and settings writers) are never charged or refused.

- `fs/quota_policy` keys settings by mount point. The mount registry reports
  each mount and unmount to it, and it binds the volume in `fs/quota_bridge`.
- Inodes are charged by the mutator that creates the name, blocks by whoever
  grows the file (`VfsQuotaWriteGuard` on the Linux paths, the hooks of
  `fs/quota_hooks.h` on the Win32 routes and FAT32 `truncate`). Delete and
  replace-rename refund the inode at once and the blocks when the space is
  freed.
- A file that is unlinked while open keeps its blocks, so it counts until its
  last handle closes; writes and `ftruncate` in between are charged and
  refunded as usual. FAT32 keeps the uid to refund in the orphan row
  (`Fat32TrackReapLocked`). Such a file does not outlive the boot, so the saved
  usage leaves it out (`Fat32OrphanBlocks`).
- Who gets a refund: RamVol records the creator, so the refund goes there
  whoever deletes (a file the kernel created has no creator to refund). FAT32
  records nobody, so the refund goes to the deleting process, and a kernel
  task's delete refunds nobody. A Linux truncate (RamVol and FAT32) refunds
  the truncating process, never more than it has charged itself.
- A soft limit's 7-day grace is saved as a wall-clock end time, so it runs
  across reboots.
- Limits and usage persist in `/QUOTA.DAT` on the system volume, a
  system-reserved name, saved every 5 s when changed and on an orderly
  shutdown. While the file cannot be written the retries slow down to one in
  5 minutes, with one warning per failure streak; any save that works (an
  admin's `quota set`, say) ends the slow-down. With no quota configured the
  `quota-flush` task blocks. Without a system volume the settings last one boot.
  A read error while the file is looked up or read at boot is not "no quota
  set": it is logged, no limits apply for that boot, and the file is not
  written over (`quota set` answers that it was not saved) until a lookup
  shows that there is none. Restart to load it.
- Mount and unmount reports carry `MountEntry::mount_seq`, so a remount that
  overtakes the unmount before it keeps its quota, also when it arrives in the
  middle of an older mount's report.

Known limits (`GAP:` in `fs/quota_policy.h`, `quota_hooks.h`,
`quota_policy.cpp`, `quota_policy_kernel.cpp`):

- Two users cannot be limited separately (see the table above).
- FAT32 stores no owner. A file a program wrote and Files or Trash deletes
  stays counted: the admin clears the count with `quota off MOUNT`, `quota on
  MOUNT` and the limits again. A file the kernel wrote, or one older than the
  quota, and a program deletes or truncates is refunded although it was never
  charged (capped at what that uid has charged, `QuotaReleaseCapped`).
- RamVol: blocks a program writes into another creator's file are refunded to
  the creator, or to nobody when the kernel created it.
- A crash or power cut loses the last few seconds of charges. After a streak of
  failed writes it loses everything since the last save that worked, and the
  next retry can be up to 5 minutes after the disk recovers.
- When the last handle of an unlinked file closes at the very moment its volume
  is mounted, unmounted or gets its quota, the usage of its user can end up
  wrong by that file (too low after an unmount, too high otherwise). When an
  open file is unlinked at the moment of an unmount, its blocks stay counted
  (too high).
- DuetFS has no quota. `chown` needs no transfer: no backend stores an owner,
  so giving a file to another user is refused.
- Over-quota creates fail with the backend's generic error, not `EDQUOT`.
