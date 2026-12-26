# In-RAM Filesystems (ramfs + tmpfs)

> **Audience:** FS authors, kernel hackers, anyone touching
> per-process root jails or `/proc` / `/sys` / `/tmp` paths
>
> **Execution context:** Kernel — ramfs built-in trees are read-only and safe at any
> interrupt level; tmpfs is task-context only (no IRQ safety)
>
> **Maturity:** ramfs v1 (constinit + per-process root + mutable
> `/proc` snapshot buffers); tmpfs v0 (writable, 16-slot flat
> namespace)

## Overview

DuetOS has two in-RAM filesystem tiers, separated by mutability:

- **ramfs** — constinit, read-only tree of files and directories
  served from `.rodata`. Hosts `/`, `/etc`, `/bin`, and the
  mutable-but-kernel-owned snapshot files under `/proc/*` and
  `/sys/*`.
- **tmpfs** — writable, flat-namespaced table behind the kernel
  shell's `/tmp`. 16 named slots × 512-byte content buffers. Lives in
  `.bss` so boot layout is fully static.

There are two `/tmp` views. Processes (Win32, Linux, native) get RamVol:
nested, quota-bounded, with subdirectories and stored mode bits. The
kernel shell's file commands on `/tmp` use the separate private tmpfs
table (16 files of 512 bytes, flat), which also holds `boot.log` and
pipe hand-off files. A file written in one view is not visible in the
other.

Together they let the kernel run with a complete VFS — including
per-process root jails — before any on-disk backend lands.

## When to Read This Page

- Adding a new `/proc` or `/sys` virtual file.
- Investigating why a sandboxed process can or can't see a path.
- Working out why a file written in the shell's `/tmp` is not visible
  to a process, or the reverse.
- Reviewing teardown semantics around the snapshot buffers.

## ramfs ([`kernel/fs/ramfs.{h,cpp}`](../../kernel/fs/ramfs.h))

### Node shape

```
struct RamfsNode {
    const char*              name;        NUL-terminated basename; empty = root
    RamfsNodeType            type;        kDir or kFile
    const RamfsNode* const*  children;    null-terminated array (kDir only)
    const u8*                file_bytes;  payload (kFile only)
    u64                      file_size;
};
```

The built-in nodes are constinit: there is no allocation and no
reference counting, and a rogue user-mode pointer cannot reach them. The
exception is `/scratch`, a small writable directory (32 files, 64-byte
names, 512 bytes each) used by kernel code, backed by a `.bss` node
pool.

### Two trees

`RamfsInit` exposes two roots:

| Root                  | Purpose                                                       |
|-----------------------|---------------------------------------------------------------|
| `RamfsTrustedRoot()`  | Rich layout (`/etc`, `/bin`, `/proc`, `/sys`, …). Every normal process inherits this. |
| `RamfsSandboxRoot()`  | One file. Sandboxed processes literally cannot name anything else. |

Each `core::Process` carries exactly one root pointer; the
per-process view of `/` is that pointer. See
[Sandboxing](../security/Sandboxing.md) for the jail story.

### Mutable snapshot buffers

A handful of "files" in the trusted root have `file_bytes`
pointing at a static buffer that the kernel periodically rewrites:

| Path                  | Snapshot function           | Cadence                              |
|-----------------------|-----------------------------|--------------------------------------|
| `/proc/boottrace`     | `RamfsBoottraceSnapshot`    | Once at end of boot.                 |
| `/proc/dumps`         | `RamfsDumpsSnapshot`        | Every heartbeat tick.                |
| `/proc/fixjournal`    | `RamfsFixJournalSnapshot`   | Every heartbeat tick.                |
| `/proc/cpuhist`       | `RamfsCpuhistSnapshot`      | Once at end of boot.                 |
| `/proc/kstat`         | `RamfsKstatSnapshot`        | Every heartbeat tick.                |
| `/sys/inspect`        | `RamfsInspectSnapshot`      | Once at end of boot.                 |
| `/proc/abi/native`    | `RamfsAbiSnapshot`          | Once at boot — constexpr table.      |
| `/proc/abi/win32`     | `RamfsAbiSnapshot`          | Once at boot — constexpr table.      |
| `/sys/syscalls`       | `RamfsSyscallsSnapshot`     | Once at boot.                        |

The `file_size` on each snapshot file is the **current** populated
length. `RamfsTeardown` resets these (cursor and size both to
zero) so a `cat` between Teardown and the next Snapshot reads
empty. The constinit subtrees are not touched.

`/proc/boottrace`, `/proc/dumps`, `/proc/fixjournal` and `/proc/kstat`
(`RamfsNodeRequiresDiagCap`) hold kernel log text, function offsets and
trap-frame registers. Every reader asks for `kCapDiag`: the handle path
(`file_route.cpp`), the Linux `open` / `read` / `stat` paths, and the native
path syscalls `SYS_READ` and `SYS_STAT`, which also refuse to tell the size.
`SYS_READ` copies ramfs bytes out through `RamfsCopyFileBytes` (the node's
lock, one 64 KiB bounce buffer), not through the node's pointer
(`test_native_fs_path_syscalls`).

### Dentry cache

Lookups go through a 128-slot direct-mapped dentry cache keyed on
`(parent, name)`. Both positive **and** negative results cache,
which kills the repeated-absent-name probe storm that loader and
DLL-search paths otherwise produce. Every create, unlink or teardown
bumps `RamfsGeneration()`, and the cache flushes itself when the number
changes, so neither positive nor negative entries go stale.

## tmpfs ([`kernel/fs/tmpfs.{h,cpp}`](../../kernel/fs/tmpfs.h))

### Shape

```
kTmpFsSlotCount  = 16   slots
kTmpFsNameMax    = 32   bytes per name
kTmpFsContentMax = 512  bytes per content buffer
```

All storage is `.bss`. Boot layout is fully static; no heap
dependency.

There is no nested directory structure under `/tmp`, no `mtime`,
no `ctime`, no permissions, no reference counting. The shape is
deliberately primitive — it serves the kernel shell, not programs.

### Operations (kernel shell and boot.log sink)

| Operation              | Behaviour                                                                |
|------------------------|--------------------------------------------------------------------------|
| Create `/tmp/<name>`   | `TmpFsTouch` — reserves a slot; succeeds idempotently on a duplicate name. |
| Write `/tmp/<name>`    | `TmpFsWrite` — replaces the slot's content; bounded by `kTmpFsContentMax`. |
| Append `/tmp/<name>`   | `TmpFsAppend` — appends to the slot's content; fills up to `kTmpFsContentMax`. |
| Read `/tmp/<name>`     | `TmpFsReadCopy` — copies the content under the lock (a consistent snapshot). `TmpFsRead` returns a pointer that a concurrent writer can change; use it for existence / length. |
| Rename `/tmp/<src>` → `/tmp/<dst>` | `TmpFsRename` — renames a slot in place (both names validated). |
| Delete `/tmp/<name>`   | `TmpFsUnlink` — frees the slot.                                          |
| List `/tmp/`           | `TmpFsEnumerate` — snapshots the slot table under the lock, then calls back outside it; empty slots elided. |

### Locking

Shells on several tasks (console input tasks, drsh, scripts; each
Dispatch chain has its own pipe file `__pipeNN__`) and the klog line
sink (appending `/tmp/boot.log` from whatever context logged) use the
slot table at once. One irqsave spinlock (`g_flat_lock`) guards it. It
is a leaf lock: nothing is called while it is held, so the "slot table
full" warning is logged after it is released. Critical sections are a
16-slot scan plus at most a 512-byte copy (`TmpFsReadCopy` copies the
caller's cap). Every entry point takes it by
try-then-acquire: when this CPU already holds it (an NMI, e.g. the NMI
watchdog, logging into the boot.log sink mid-operation) the call fails
instead of self-deadlocking, and that log line is not appended.
`TmpFsUnlink` zeroes the freed slot's name and content, and wipes and frees a
private file's body.

### Private files

Names starting with `__pipe` (`kTmpFsPrivatePrefix`) are private: only
`TmpFsWritePrivate` creates them, owned by the caller key the shell
registers (`TmpFsSetCallerKeyFn(&ShellChainKey)`, one key per task).
Every other key's read, list, write, append, touch, unlink and rename miss
them, and the public API refuses to create or rename anything into the
prefix. The shell's pipe stages use this for their handoff files.

A private file's body is a heap block of its exact length, up to 256 KiB
(`kTmpFsPrivateContentMax`), owned by the slot: allocated and filled before
the lock is taken, and wiped and freed after it when the file is overwritten
or unlinked. A longer body or a failed allocation returns false and nothing
is cut. Readers take it in pieces with `TmpFsReadAt`, which fails if the file
changes between two pieces.

### Why kept separate from ramfs

ramfs's read-only constinit shape is the wrong fit for a general writable
tier: that needs allocation, child-array resizing and reference counting,
and would force every reader to take a lock that the read-only design
avoids. Processes use RamVol for that; tmpfs stays the small fixed table
behind the shell.

## RamVol (the writable RAM volume, also in `tmpfs.{h,cpp}`)

`RamVol*` is the nested, quota-bounded RAM filesystem behind `/run`, `/tmp`
and friends (frames charged against a boot-time quota). Its node identity
rules are what file mmaps and the page cache depend on:

- **Node ids.** Every node gets a `u64` id at creation from a counter that
  never repeats, under `g_ram_lock`. A rename or `RENAME_EXCHANGE` keeps
  the id. An id -> node bucket index (`g_ram_id_index`) finds a node in one
  bucket walk, wherever it is now, without walking the tree with IRQs off.
- **Page-cache identity.** A RamVol file's page-cache object is keyed by
  its node id (`fs/page_cache_identity.h`), never by its path. Fills and
  writebacks address the node by id (`RamVolReadNode`, `RamVolWriteNode`).
  `write(2)` and truncate notes carry the id that `RamVolWrite` or
  `RamVolTruncate` reached under the same lock hold (`node_out`). Looking
  the path up again after the call could already name a different file
  (unlink + create in between). A RamVol note without an id is dropped.
- **Unlinked while open or mapped (POSIX).** A Linux open file description
  takes a node reference when it is created (`LinuxFdPrepare`,
  `RamVolNodeAcquireById`) and drops it in the release funnel on the last
  close (`OfdReleaseAndReap` in `proc/linux_ofd_pool.h`). A Linux mmap takes
  its own, by the descriptor's node id and never by its path, and the
  page-cache context's destroy callback drops it (`RamVolNodeRelease`). An unlink, or a rename that replaces the node,
  removes the name. A referenced node stays alive as an orphan: out of the
  tree, still in the id index, frames still charged to the quota. Unfaulted
  or evicted pages of the mapping, and every call on the descriptor, still
  reach the file's data. The last
  release frees it and retires its id. A fill that finds no node is an I/O
  error (SIGBUS), never a zero fill.
- **Retention.** Dirty pages a writeback could not deliver are retained,
  up to 16 files and 2048 pages plus the files being retried
  (`mm/page_cache.h`). A gone file's pages drop quietly at the last release
  and are not counted in `dropped_dirty_pages`.

Lock order: the page-cache mutex and `g_ram_lock` never nest. If they ever
did, the only legal order would be the mutex, then the spinlock.

Create, write and mode rules:

- **Exclusive create.** `RamVolCreate` is idempotent (an existing file is
  success). `RamVolCreateExclusive(path, &node)` is the `O_CREAT|O_EXCL` /
  `CREATE_NEW` form: the existence check and the create are one hold of
  `g_ram_lock`, so of two racing creators exactly one gets `Created` (with
  the new node id, the identity a rollback must check before unlinking)
  and the other `Exists`. `NotFound` covers a bad name or a missing /
  non-directory parent. Both Linux `open(O_CREAT|O_EXCL)` (`syscall_file.cpp`)
  and Win32 `SYS_FILE_CREATE` (`file_route.cpp`) call it directly.
- **Node-addressed Linux fd operations.** Open Linux RamVol regular-file
  descriptors capture the file's node id in `vfs_object` at open time
  (`RamVolCreateExclusive` `node_out`, `RamVolCreate` `node_out`, or
  single-lock `RamVolStatWithNode`) and route read,
  write (including atomic `O_APPEND`), `lseek(SEEK_END)`, `fstat`, `fchmod`,
  `ftruncate`, `fallocate`, and cgroup read pre-clamps through
  `RamVolReadNode`, `RamVolWriteFileNode`, `RamVolStatNode`,
  `RamVolChmodNode`, and `RamVolTruncateNode` (leaving `RamVolWriteNode`
  in-place-only for mmap writeback). A rename or recreate under the old path
  never redirects an open fd. `GAP:` a Win32 `Win32FileHandle`
  (`file_route.cpp`) stays path-based without a node-id field, so it holds
  no reference.
- **Metadata quota and caps.** Every post-init RamVol node charges
  `kRamVolNodeQuotaBytes` (256 B, plus `target_len + 1` for symlinks) to
  `g_ram_used_bytes` and refunds it in `RamDestroyNodeLocked`. `RamVolInit`'s
  four bootstrap skeleton directories (`/`, `/run`, `/run/lock`, `/tmp`) are
  exempt so init succeeds if `ramfs-mib` clamps to 0. Hard caps bound total
  live nodes (`kRamVolMaxNodes = 4096`) and immediate children per directory
  (`kRamVolMaxDirChildren = 1024`; cross-dir rename into a full directory
  returns `RamVolRenameStatus::NoSpace` / `-ENOSPC`, while `RENAME_EXCHANGE`
  keeps both counts unchanged).
- **Shrink zeroing.** Shrinking a file through `RamVolTruncate` or
  `RamVolTruncateNode` (`RamTruncateFileLocked`) frees dropped whole frames
  and zeroes `[new_size % 4096, 4096)` in the retained partial last frame so
  subsequent regrows or writes past EOF never expose stale tail bytes.
- **Failed writes roll back.** A write or grow that runs out of frames
  part-way frees the frames it took, so the file keeps exactly its old
  frames and quota charge (`RamFramePool`). A `RamVolWrite` /
  `RamVolAppend` that created its file and then failed removes it again:
  a failed write never leaves an empty file behind. Host test:
  `test_w3u_bd_fs_metadata`.
- **Permission bits.** Every node stores `mode & 07777`: 0644 for a new
  file, 0755 for a directory, 0777 for a symlink (`RamVolDefaultMode`).
  `RamVolChmod` changes it (refused for a sealed node or a symlink);
  `RamVolMode` reads it, and Linux `stat` / `fstat` (`LinuxStatCanonicalPath`
  and `LinuxFillStatFromSnapshot`) report it. The bits are stored only:
  access to RamVol is gated by capabilities and namespaces, never by mode
  bits. Linux `chmod` / `fchmod` / `fchmodat2` on RamVol store through it
  and publish `IN_ATTRIB`. Other backends: FAT32 and exFAT take Linux `chmod` and
  `chown` as a silent no-op (vfat `quiet`, `EROFS` on a read-only volume;
  see [FAT32](FAT32.md#known-limits--gaps)). DuetFS stores modes, so
  `chmod` sticks there and `stat` reports it (see
  [DuetFS](DuetFS.md#posix-permission-bits)). ext4, NTFS, the embedded
  ramfs and the virtual `/dev`, `/proc` and cgroup objects keep no mode,
  so there a request for exactly the mode `stat` reports succeeds and
  anything else is `EPERM`. On all of these, DuetFS included, `chown`
  takes only uid/gid 0 or -1.

## Threading & Locking Model

- **ramfs**: stateless traversal over `.rodata`. Safe from IRQ.
  Snapshot writers (`Ramfs*Snapshot`) hold their respective source
  ring's lock during the format — heartbeat thread context, not
  trap context.
- **tmpfs**: one irqsave leaf spinlock (`g_flat_lock`) guards the
  slot table; see [Locking](#locking) above.
- **RamVol**: one reentrant spinlock (`g_ram_lock`) covers every
  public op; existence checks and the mutation they guard (exclusive
  create, `RENAME_NOREPLACE` / `RENAME_EXCHANGE`, node-id I/O) are one
  hold of it. The lock keeps interrupts off, so frames are never
  allocated, zeroed or freed under it (`RamFramePool`): a growing call
  charges the missing frames to the quota, drops the lock, zeroes them and
  tries again; dropped frames are freed after the lock is released. A
  syscall runs with interrupts off from entry to return, so that work also
  sits in a `sched::TaskIrqWindow`, which turns them on when no lock or
  interrupt frame is active. What stays under the lock is attaching the
  frames (one pointer copy) and copying the caller's bytes. Host test:
  `test_irq_off_windows` (it models IF).

## Capability Surface

Neither ramfs nor tmpfs themselves are cap-gated; the VFS
syscalls that reach them are. A sandboxed process with the
sandbox root cannot reach `/tmp` because the path simply does not
exist under its root. A trusted process with the trusted root
sees `/tmp` and reaches RamVol. The tmpfs slot table is reached only by
kernel code (the shell and the boot.log sink).

See [Capabilities](../security/Capabilities.md) for `kCapFsRead` /
`kCapFsWrite` definitions.

## Known Limits / GAPs

- **The built-in ramfs trees are immutable.** Adding a new `/proc` file
  means editing the constinit tree in `ramfs.cpp`. Only `/scratch` is
  writable.
- **tmpfs has no subdirectories.** `/tmp/foo/bar` is rejected.
- **tmpfs has no permissions or owner.** Shell commands can read, write
  and delete every slot except another task's private pipe files.
- **tmpfs is not persisted.** A reboot wipes every slot.
- **tmpfs slot count is fixed at 16.** Bumping the limit is a
  one-line constant; sizing is conservative until a real workload
  pushes against it.

## Related Pages

- [VFS](VFS.md) — the path walker that consumes both backends.
- [Mount Registry](Mount-Registry.md) — registry shape (ramfs sits
  outside the per-FsType vtable on purpose).
- [Sandboxing](../security/Sandboxing.md) — per-process root
  selection.
- [Process Model](../kernel/Process-Model.md) — where `root` lives
  on `Process`.
- [Diagnostics](../kernel/Diagnostics.md) — the snapshot files
  under `/proc` are the read-side surface for these subsystems.
