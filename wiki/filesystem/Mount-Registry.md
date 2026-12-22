# VFS Mount Registry

> **Audience:** FS authors, kernel hackers
>
> **Execution context:** Kernel — boot init + shell mutator paths; lookup
> is process-context-safe from any caller
>
> **Maturity:** v0 — registry + longest-prefix resolution + per-FsType
> lookup vtable; ramfs intentionally not in the vtable

## Overview

[`kernel/fs/mount.{h,cpp}`](../../kernel/fs/mount.h) tracks the
binding between a mount point in the kernel's path namespace and a
backend-specific lookup key + filesystem type. `VfsResolve` consults the
registry on every lookup, dispatches the longest-prefix match to
the backend's per-`FsType` vtable, and falls back to the ramfs
root for paths that don't match any mount.

A mount point is the single source of truth for "which backend
serves this path." Once a backend is in the table, every consumer
(shell, file-route layer, syscall surface) reaches it the same way.

## When to Read This Page

- Wiring a new on-disk filesystem backend into the VFS.
- Investigating a shell `mount` / `mount -u` failure or a stale
  registry entry after an installer run.
- Reviewing a slice that introduces a per-process namespace mask
  (process-visible vs. globally-mounted distinction).

## Table Shape

```
kMaxMounts = 16    fixed-size flat array, linear scan add / lookup
struct MountEntry {
    char     mount_point[64];   canonical absolute path
    FsType   fs_type;           Ramfs | Fat32 | Ext4 | Ntfs | DuetFs | RamVol | Exfat | Smb2 | Nfs3
    u32      block_handle;      backend key; meaning depends on fs_type
    u32      mount_seq;         monotonic id, ever-incrementing
    bool     in_use;
    bool     read_only;         read-only view, whatever the volume allows
    u32      expected_block_generation;    non-zero: pinned generation (FAT32 / DuetFS)
    u64      expected_mount_incarnation;   non-zero: pinned FAT32 mount incarnation / exFAT mount epoch
};
```

Sizing is deliberately small. The expected steady-state mount count
on a workstation install is ≤8 (root + ESP + system + crash-dump +
maybe a removable / DuetFS host); the table grows when a real
workload demands it.

`mount_seq` is a monotonic counter that increments on every mount
event ever recorded — re-using a freed slot will not collide with
a stale `MountId` from a previous mount. Consumers that cache a
`MountId` across unmount/mount cycles read `mount_seq` to detect
the swap.

Despite its historical field name, `block_handle` is not uniformly a raw
block-layer handle. SMB2 and NFSv3 store their client handle. FAT32 stores
its volume-registry index (including valid index `0`), exFAT stores
`volume_index + 1`, ext4/NTFS store an opaque block handle (where handle `0`
is valid), and ramfs/ramvol use literal `0`. DuetFS normally stores an
opaque block handle but deliberately reserves all-ones for its memory-backed
boot volume. `VfsMount` validates these backend-specific rules instead of
treating either zero or all-ones as universally absent.

## API

| Function                          | Purpose                                                                              |
|-----------------------------------|--------------------------------------------------------------------------------------|
| `VfsMount(path, fs, handle)`      | Register a new mount. Rejects mounting on top of an existing mount.                  |
| `VfsMountReadOnly(path, fs, handle)` | As `VfsMount`, with `MountEntry::read_only` set whatever the volume allows (a read-only view of a writable volume). Self-test caller only today (GAP). |
| `VfsMountPinned(path, fs, handle, gen, incarnation)` | As `VfsMount`, pinned to a block generation and FAT32 mount incarnation or exFAT mount epoch; a replaced device fails closed. |
| `VfsMountForeignFat32ReadOnly(path, handle)` | Probe a foreign FAT32 device and mount it strictly read-only. |
| `VfsMountForeignExfatReadOnly(path, handle)` | The same for exFAT. |
| `VfsMountSmb2Share(path, handle, ro)` | Mount a connected SMB2 share. |
| `VfsMountNfsExport(path, handle, ro)` | Mount an NFSv3 export. |
| `VfsMountLookupEntry(entry, subpath, node)` | Lookup through a resolved entry, enforcing its pins before the backend runs. |
| `VfsUmount(id)`                   | Drop a mount by id. Idempotent.                                                      |
| `VfsMountFind(path)`              | Exact-match lookup. Returns the entry pointer (stable until that mount's umount).    |
| `VfsMountResolve(path, &sub)`     | **Longest-prefix** lookup. Returns the matched entry plus the in-mount subpath.      |
| `VfsMountEnumerate(cb, cookie)`   | Walk every active mount; callback returns false to stop early.                       |
| `VfsMountCount()`                 | Live mount count.                                                                    |
| `VfsBackendForFsType(t)`          | Return the per-FsType `VfsBackendOps` vtable, or nullptr if no backend is wired.     |

`VfsMountResolve` is component-aware: a mount of `"/disk/0"` matches
`"/disk/0"`, `"/disk/0/"`, `"/disk/0/SUB"`, but **not** `"/disk/01"`.
The matched-prefix string must end at a path-component boundary.

## Per-FsType Lookup Vtable

```
VfsBackendOps {
    VfsBackendLookupFn lookup;   bool(u32 block_handle, const char* subpath, void* out_node)
    VfsBackendLookupFromNodeFn lookup_from_node;
                                 bool(const void* root_node, const char* rel_path,
                                      u64 rel_path_max, void* out_node); stays under root_node
};
```

`VfsResolve` calls `lookup` with the subpath returned by
`VfsMountResolve` and the entry's `block_handle`. The backend
returns its private vnode in `out_node`; callers stash that opaque
pointer into the resulting `VfsNode` and dispatch by `VfsBackend`
on subsequent reads.

Today's wiring:

| FsType        | Backend ops registered?         |
|---------------|---------------------------------|
| Ramfs         | **No** — see "Why no ramfs"     |
| Fat32         | Yes                             |
| Ext4          | Yes — `g_ext4_ops`, returns an Ext4-tagged node |
| Ntfs          | Yes — `g_ntfs_ops`, returns an Ntfs-tagged node |
| DuetFs        | Yes                             |
| RamVol        | Yes                             |
| Exfat         | Yes — `g_exfat_ops` → `ExfatLookup` (read-only mount; subdirectory paths resolve) |
| Smb2          | Yes                             |
| Nfs3          | Yes                             |

`VfsBackendForFsType` returns nullptr only for types with no
registered ops; for those `VfsResolve` falls back to the ramfs root
instead of returning a misleading "not found."

## When a volume is replaced

A registry slot or block handle in a `VfsNode` can name another disk by the time
the node is read: `mount -u` frees the slot and the next mount takes it. Each
backend has to answer that with an error, never with the other disk's data:

| Backend | What ties a node to its mount |
|---------|-------------------------------|
| FAT32   | `mount_incarnation`, in the pins and in every `DirEntry` |
| exFAT   | the mount epoch, in `expected_mount_incarnation`; read through the `*Pinned` calls |
| DuetFS  | `expected_block_generation`; read through `DeviceForMountHandleForGeneration` |
| ext4, NTFS | no unmount: a volume keeps its slot from the boot scan on, and its transfers fail by block generation once the disk changed. A new probe puts another disk into the slot: a node has the generation from the start of its lookup in `expected_block_generation`, and the shell's readers and the program loader compare it with the volume's `block_generation` after each read |
| SMB2, NFSv3 | the handle carries a generation |

A new reader must use the node's pin. Taking the pin from the slot after the
resolve is too late (`tests/host/test_vfs_remount_read.cpp`). So is handing on
the path of an entry that was already found or shown: the next function looks it
up again, on whatever disk is there by then. Hand on the entry, or its
`mount_incarnation` with the path (`SpawnPeFromFat32`; test
`tests/host/test_fat32_remount_callers.cpp`).

## Why no ramfs in the vtable

`VfsResolve` is **always** called with an explicit ramfs root
argument (`Process::root`). If ramfs were in the global mount
vtable, a process could see another root through the global table —
defeating the per-process jail in
[Sandboxing](../security/Sandboxing.md). The mount registry knows
about ramfs entries (the shell can list them, the boot init creates
them) but it never asks the registry for the lookup function. Path
resolution against ramfs ALWAYS starts from `Process::root`.

This is the only intentional asymmetry between FS backends in the
registry. Any new in-RAM backend must follow the same rule.

## Threading & Locking Model

One IRQ-save spinlock, `g_mount_table_lock` (`mount.cpp`), guards
every table read and write; the duplicate-mount-point check and the
insert share one hold. Backend validation, which may block, runs before
the lock is taken. Mutators include boot init, `mount -t` / `mount -u`,
`mkfs.duetfs` and the installer.

## Boot Time Self-Test

`VfsMountSelfTest` runs from `kernel_main` alongside the other
boot self-tests:

1. Register a synthetic FAT32 mount at a unique path.
2. Look it up by path; assert the returned entry matches.
3. Verify FAT32 volume index `0` can be mounted and unmounted.
4. Verify `VfsMountResolve` matches a deeper subpath correctly.
5. Unmount; assert the lookup misses.

A regression in path comparison or table bookkeeping panics the
kernel at boot.

## Shell Surface

```
shell$ mount                                             # list every active mount
shell$ mount -t fat32|vfat|exfat [-o ro] <block-handle> <mount-point>
shell$ mount -t nfs [-o ro|rw] <a.b.c.d>:<export> <mount-point>
shell$ mount -t smb2 [-o ro|rw] //[<domain>;]<user>@<a.b.c.d>/<share> <mount-point> <password>
shell$ mount -u <mount-point>                            # detach
```

Every form needs an admin session. A FAT32 or exFAT volume mounted this
way is a foreign volume and is always read-only; take the block handle
from `lsblk`. `mount -u` refuses system and boot mounts.

The list path is `CmdMount` in `kernel/shell/shell_storage.cpp`; attach
and detach live in `kernel/shell/shell_netfs_mount.cpp`.

## Known Limits / GAPs

- **Ext4 / NTFS are never mounted in normal use.** Nothing outside the
  boot self-tests mounts `FsType::Ext4` or `FsType::Ntfs`, and `mount -t`
  accepts neither, so files on those volumes are not reachable by path.
- **Mount visibility follows the process root.** Mounts are visible to
  processes with the trusted root. A sandboxed or custom root sees a
  mount only when its own tree contains the mount-point directory
  (`VfsMountVisibleFromRoot`). There is no finer per-process mask.

## Related Pages

- [VFS](VFS.md) — the path walker that consumes this table.
- [FAT32](FAT32.md), [ext4](ext4.md), [NTFS](NTFS.md),
  [DuetFS](DuetFS.md), [exFAT](exFAT.md) — the per-backend pages.
- [GPT](GPT.md) — partition discovery; output feeds `VfsMount`.
- [Sandboxing](../security/Sandboxing.md) — why ramfs sits outside
  the vtable.
