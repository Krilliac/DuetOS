#pragma once

#include "util/types.h"

/*
 * DuetOS — VFS mount registry, v0 (Stage 6 first slice).
 *
 * A "mount" pairs a backing block device + filesystem type with a
 * mount point in the kernel's path namespace. v0 is BOOKKEEPING
 * ONLY — VfsMount records the binding so the shell (and later
 * VfsLookup) can enumerate active mounts, but lookups themselves
 * still go through the constinit ramfs trees. Teaching VfsLookup
 * to switch backends at a mount point is the Stage 6 second
 * slice; the registry has to land first because a mount point is
 * a prerequisite for the routing slice.
 *
 * The first real consumer is the kernel shell: `mount` lists
 * active mounts; `mount /dev/sda1 /mnt/disk` registers a binding.
 *
 * Context: kernel. Init runs at boot before the first VfsLookup
 * call. The table is a fixed-size flat array — kMaxMounts
 * entries — with linear-scan add / lookup. No locking yet
 * because the only mutator paths are boot init + the kernel
 * shell, both single-threaded today; SMP / multi-process mount
 * will need a spinlock around the table.
 */

namespace duetos::fs
{

inline constexpr u32 kMaxMounts = 16;

/// Filesystem backend. Stage 6 first slice ships only the type tag;
/// the routing slice adds the per-type lookup vtable.
enum class FsType : u32
{
    Ramfs = 0,
    Fat32 = 1,
    Ext4 = 2,
    Ntfs = 3,
    DuetFs = 4,
    RamVol = 5, ///< frame-backed writable RAM volume; synth (block_handle == 0) like Ramfs
    Exfat = 6,  ///< read-only VFS tier; fs::exfat::* (root directory only, see fs/exfat.h)
    Smb2 = 7,   ///< SMB2/SMB3 network share; net::smb2::* (mounted under /smb/<name>)
    Nfs3 = 8,   ///< ONC-RPC v2 / NFSv3 network export; net::nfs::* (mounted under /nfs/<name>)
};

const char* FsTypeName(FsType t);

/// Opaque mount identifier handed back from `VfsMount`.
using MountId = u32;
inline constexpr MountId kInvalidMountId = 0xFFFFFFFFu;

struct MountEntry
{
    char mount_point[64]; // canonical absolute path, NUL-terminated
    FsType fs_type;
    u32 block_handle; // block-layer handle, 0 for ramfs / synth
    u32 mount_seq;    // monotonic sequence id (mount events ever recorded)
    bool in_use;
    bool read_only;                 // true for explicit read-only interop mounts (e.g. foreign FAT32)
    u32 expected_block_generation;  // non-zero: pinned block generation (FAT32 / DuetFS)
    u64 expected_mount_incarnation; // non-zero: pinned FAT32 Volume::mount_incarnation or exFAT mount epoch
};

/// Register a new mount. Validates the mount point (must start with
/// '/', non-empty, fits in MountEntry::mount_point), the fs type,
/// and the block handle (must be non-zero for non-ramfs types).
/// Refuses to mount on top of an existing mount (caller must
/// VfsUmount first). Returns the assigned MountId or
/// kInvalidMountId on failure.
MountId VfsMount(const char* mount_point, FsType fs_type, u32 block_handle);

/// As `VfsMount`, with `MountEntry::read_only = true` whatever the backing
/// volume allows: a read-only view of a volume that is writable through
/// another mount point. Path mapping reports it as
/// `VfsBackendTarget::read_only`.
// GAP: no production caller (only fs::routing's SYS_FILE_SET_MODE boot self-test) and only SYS_FILE_SET_MODE and the Linux chmod path refuse a read-only DuetFS mapping - revisit with a `mount -o ro` front end and the other by-path DuetFS mutators.
MountId VfsMountReadOnly(const char* mount_point, FsType fs_type, u32 block_handle);

/// Generation- and incarnation-pinned sibling of `VfsMount`: validates that
/// the live FAT32 / exFAT volume or DuetFS block device matches the expected
/// generation / mount_incarnation before registering the mount and records
/// both pins on `MountEntry` so subsequent lookups fail closed on replacement.
MountId VfsMountPinned(const char* mount_point, FsType fs_type, u32 block_handle, u32 expected_block_gen,
                       u64 expected_mount_incarnation = 0u);

/// Lookup `subpath` through a resolved `MountEntry`, enforcing any pinned
/// `expected_mount_incarnation` / `expected_block_generation` on FAT32, exFAT
/// and DuetFS mounts before dispatching to the filesystem backend.
bool VfsMountLookupEntry(const MountEntry& me, const char* subpath, void* out_node);

/// Explicit, opt-in, strictly READ-ONLY mount for a foreign FAT32
/// block device (Windows ESP, Linux FAT, USB media). Probes the BPB
/// through `fat32::Fat32MountForeignReadOnly` (running full
/// `ValidateGeometry`, placing the volume at slot >= 1 — NEVER slot 0
/// — with `Volume::read_only = true` and no `BlockOwnedRegionAdd`),
/// then binds it into the VFS mount registry at `mount_point` with
/// `MountEntry::read_only = true`. Returns `kInvalidMountId` on any
/// validation, BPB, or registry failure without leaking a volume slot.
/// A successful mount holds a claim on the volume; after `VfsUmount` give it
/// back with `fat32::Fat32ReleaseForeignVolume` and the entry's
/// `expected_mount_incarnation`.
MountId VfsMountForeignFat32ReadOnly(const char* mount_point, u32 block_handle, u32* out_volume_idx = nullptr);

/// Explicit, opt-in, strictly READ-ONLY mount for a foreign exFAT
/// block device (Windows/macOS SD cards, USB media). Probes the VBR
/// and loads the on-disk Up-case Table through
/// `exfat::ExfatMountForeignReadOnly` (placing the volume at slot >= 1
/// — NEVER slot 0 — with `Volume::read_only = true` and no
/// `BlockOwnedRegionAdd`), then binds it into the VFS mount registry
/// at `mount_point` with `MountEntry::read_only = true`. Returns
/// `kInvalidMountId` on any failure without leaking a volume slot.
/// `exfat::ExfatReleaseForeignVolume` gives the claim back after `VfsUmount`.
MountId VfsMountForeignExfatReadOnly(const char* mount_point, u32 block_handle, u32* out_volume_idx = nullptr);

/// Mount a registered SMB2/SMB3 share handle (opaque, from `Smb2RegisterMount`)
/// into the VFS mount registry at `mount_point` (e.g. `"/smb/public"`).
/// Validates the mount point and verifies `smb2_handle` refers to an active
/// SMB2 mount slot before binding. Returns `kInvalidMountId` on failure.
MountId VfsMountSmb2Share(const char* mount_point, u32 smb2_handle, bool read_only = false);

/// Mount a registered NFSv3 export handle (opaque, generation-tagged)
/// into the VFS mount registry at `mount_point` (e.g. `"/nfs/export"`).
/// Validates the mount point and verifies `nfs_handle` refers to an active
/// NFS mount slot before binding. Returns `kInvalidMountId` on failure.
MountId VfsMountNfsExport(const char* mount_point, u32 nfs_handle, bool read_only = false);

/// Drop a mount. Returns true on success, false if the id is
/// unknown or already free.
bool VfsUmount(MountId id);

/// Number of currently-active mounts.
u32 VfsMountCount();

/// Enumerate every active mount. Stops early if the callback
/// returns false. Safe to call from any context — the table is
/// not modified during the walk.
using VfsMountEnumCb = bool (*)(const MountEntry& entry, MountId id, void* cookie);
void VfsMountEnumerate(VfsMountEnumCb cb, void* cookie);

/// Find a mount by its mount-point path. Exact-match only —
/// "/mnt/disk" won't match "/mnt/disk/sub". Returns nullptr if
/// no entry. Pointer is stable until the matching VfsUmount call.
const MountEntry* VfsMountFind(const char* mount_point);

/// Return the live mount-table entry pointer for `id`, or nullptr if invalid,
/// unmounted, or (when `expected_mount_seq != 0`) replaced by a newer mount
/// sequence. Prefer value snapshots via `VfsMountResolveVisibleCopy`.
const MountEntry* VfsMountEntryById(MountId id, u32 expected_mount_seq = 0u);

/// Resolve `path` to the longest mount-point that's a prefix of
/// it. Sets `*out_subpath` to the path component _inside_ the
/// matched mount (always starts with '/' — the matched prefix is
/// stripped, leaving the remainder rooted at the mount). Returns
/// nullptr if no mount matches. Useful to teach the file-routing
/// layer to dispatch by mount registry rather than by hard-coded
/// prefix string. A mount of "/disk/0" matches "/disk/0",
/// "/disk/0/", and "/disk/0/SUB/FILE.TXT"; it does NOT match
/// "/disk/01" (component-aware comparison — the mount point's
/// trailing path component must end at a boundary in `path`).
const MountEntry* VfsMountResolve(const char* path, const char** out_subpath);

/// Boot-time self-test: register, enumerate, find, unmount and
/// assert each step. Panics on mismatch. Cheap and runs once.
void VfsMountSelfTest();

// =====================================================================
// Per-FsType lookup vtable (Stage 6 second slice).
//
// `VfsResolve` (in `vfs.h`) dispatches across mount points by
// asking the mount registry for the longest-prefix match, then
// calling the resolved entry's `FsType` lookup function with the
// in-mount subpath. Each backend that wants to be reachable
// through `VfsResolve` registers a `VfsBackendOps` struct via the
// `VfsBackendForFsType` query.
//
// Ramfs is intentionally NOT in this vtable — `VfsResolve` is
// always called with an explicit ramfs `root` argument, and a
// ramfs entry in the mount registry would otherwise let any
// process see another root through the global mount table.
// =====================================================================

/// Resolve `subpath` (volume-relative, leading-slash tolerated)
/// in the backend identified by `block_handle`. Fills `*out_node`
/// (which the caller treats as opaque — see `VfsNode` in `vfs.h`)
/// and returns true on success, false on miss / I/O error / bad
/// arguments. `out_node` storage is provided as a `void*` so this
/// header doesn't have to pull `vfs.h`; `mount.cpp` casts it back
/// to `VfsNode*` internally. The vtable shape stays narrow on
/// purpose — adding more methods (read / readdir / stat) lands
/// in follow-up slices when callers actually need them.
using VfsBackendLookupFn = bool (*)(u32 block_handle, const char* subpath, void* out_node);

/// Resolve `rel_path` (bounded by `rel_path_max`, strictly confined to the
/// subtree rooted at `root_node`) inside the backend that owns `root_node`.
/// `root_node` and `out_node` are opaque `const VfsNode*` / `VfsNode*`
/// pointers so this header stays free of `vfs.h`. Implementations must reject
/// `..` traversal and never escape `root_node`.
using VfsBackendLookupFromNodeFn = bool (*)(const void* root_node, const char* rel_path, u64 rel_path_max,
                                            void* out_node);

struct VfsBackendOps
{
    VfsBackendLookupFn lookup;
    VfsBackendLookupFromNodeFn lookup_from_node;
};

/// Returns the ops table for `t`, or nullptr if no backend is
/// registered. FAT32, DuetFS, RamVol, ext4, NTFS, exFAT, SMB2, and NFSv3 are wired;
/// each surfaces a backend-tagged VfsNode that VfsResolve hands back.
const VfsBackendOps* VfsBackendForFsType(FsType t);

} // namespace duetos::fs
