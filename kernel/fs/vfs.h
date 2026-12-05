#pragma once

#include "util/types.h"
#include "fs/exfat.h"
#include "fs/fat32.h"
#include "fs/ramfs.h"

/*
 * DuetOS VFS — v0.
 *
 * "VFS" is generous: today the only backend is ramfs (kernel/fs/ramfs.h),
 * and this header's only responsibility is path resolution starting
 * from an explicit root. The abstraction is shaped so the day a real
 * disk-backed FS lands, the lookup primitive doesn't change — only
 * the leaf "read the bytes" path opens up.
 *
 * The path-resolution rules are deliberately strict and jail-friendly:
 *
 *   - Every resolution starts from a caller-supplied root. There is
 *     NO ambient "global filesystem root". A process's root is
 *     `Process::root` (which the kernel picks at spawn based on
 *     the process's trust level).
 *
 *   - Absolute paths ("/foo/bar") are resolved from the root.
 *     Relative paths ("foo/bar") are resolved from the root.
 *     There is no concept of a per-process "cwd" yet — every path
 *     is root-relative. That's a feature: a sandboxed process
 *     literally cannot name anything outside its root.
 *
 *   - ".." is REJECTED, not interpreted as "parent directory".
 *     Allowing ".." to climb would break sandbox containment the
 *     moment the sandbox root is embedded inside a richer tree.
 *     v0 stays safe-by-default; a future "canonical resolve" can
 *     add ".." with explicit anchoring at the process root.
 *
 *   - "." is accepted and skipped.
 *
 *   - Trailing slashes are tolerated.
 *
 *   - Empty components (consecutive slashes, "//") are tolerated
 *     and skipped.
 *
 *   - Lookups never follow a symlink — we don't have symlinks. If
 *     we ever do, a symlink that points outside the jail root
 *     must resolve through the caller's root, not the kernel's.
 *
 *   - Lookups that walk through a file-typed node fail (can't
 *     `cd` into a regular file).
 *
 * Return value is a const pointer to the resolved node, or nullptr
 * if any component is missing / rejected / malformed. Callers MUST
 * NOT mutate the returned node (everything lives in .rodata today).
 *
 * Context: kernel. Safe at any interrupt level — pure pointer walk
 * over constinit data.
 */

namespace duetos::fs
{

struct MountEntry;

/// Resolve `path` starting from `root`. `path` may begin with '/'
/// (absolute against root) or not (relative to root, same effect).
/// Returns the resolved node, or nullptr on any failure.
///
/// `path` must be a kernel-pointer NUL-terminated string. Syscall
/// handlers that accept user-supplied paths MUST first CopyFromUser
/// into a kernel buffer before calling this — VfsLookup does not
/// touch user memory.
///
/// `path_max` bounds the number of bytes we'll scan from `path`
/// before declaring it malformed. Kept explicit (rather than strlen)
/// so a missing NUL doesn't run off into adjacent data.
const RamfsNode* VfsLookup(const RamfsNode* root, const char* path, u64 path_max);

/// Comprehensive self-test of the path resolver against the seeded
/// ramfs trees. Asserts every documented behaviour: positive lookups,
/// jail containment (sandbox root cannot see trusted paths), ".."
/// rejection, "." pass-through, empty-component tolerance, trailing
/// slash tolerance, walk-through-file rejection, null/zero-length
/// guards, and path_max truncation. Panics on any failure.
///
/// Runs at boot from kernel_main, before address-space isolation
/// brings up ring 3 — a VFS regression here is fatal because every
/// later subsystem (sandboxing, file syscalls) layers on these rules.
void VfsSelfTest();

// =====================================================================
// Generic VFS node + cross-mount resolver (Stage 6 second slice).
//
// `VfsLookup` above is ramfs-only by signature: it returns a
// `RamfsNode*` and walks a ramfs tree from a given root. That's
// enough for sandbox enforcement and the constinit trees, but it
// cannot answer "what does `/disk/0/SUB/INNER.TXT` resolve to?"
// because that path crosses a FAT32 mount point — the file lives
// in a different backend.
//
// `VfsResolve` is the cross-mount sibling. It returns a tagged
// `VfsNode` so callers can hold "the resolved thing" without
// caring which backend produced it. Two backends ship today —
// Ramfs (constinit trees + the per-process root) and Fat32
// (registered via `VfsMount` at boot for every probed volume).
// New backends register a `VfsBackendOps` table in `mount.cpp`
// and `VfsResolve` dispatches through `VfsBackendForFsType`.
//
// The `VfsLookup` API is preserved verbatim for ramfs-only
// callers — sandbox enforcement, syscall path resolution against
// `Process::root` — so the two coexist while the fleet of
// callers migrates.
// =====================================================================

enum class VfsBackend : u8
{
    Invalid = 0, ///< default-constructed / "miss" sentinel
    Ramfs = 1,
    Fat32 = 2,
    DuetFs = 3,
    RamVol = 4, ///< frame-backed writable RAM volume (fs::RamVol*, mounted at /run)
    Ext4 = 5,   ///< ext4 read-only tier (Linux data partitions); fs::ext4::*
    Ntfs = 6,   ///< NTFS read-only tier (Windows interop); fs::ntfs::*
    Exfat = 7,  ///< exFAT read-only tier (root dir only); fs::exfat::*
};

/// Resolved node — backend-tagged. Storage is by-value so the
/// caller doesn't have to track lifetime against a backend's
/// internal table; the FAT32 entry is a snapshot copy (mirrors
/// `Fat32LookupPath`'s caller-owned-out shape).
struct VfsNode
{
    VfsBackend backend;
    /// Ramfs-backed nodes — pointer into the constinit ramfs tree.
    /// Stable for the kernel's lifetime.
    const RamfsNode* ramfs;
    /// FAT32-backed nodes — volume index + a snapshotted DirEntry.
    /// `fat32_volume_idx` indexes into `fs::fat32::Fat32Volume(...)`;
    /// `fat32_entry` carries the resolved entry by value.
    u32 fat32_volume_idx;
    fat32::DirEntry fat32_entry;
    /// DuetFS-backed nodes — mount block_handle (used to rebuild a
    /// `duetfs::Device` via `DeviceForMountHandle`) plus a snapshot
    /// of the node's id / kind / size / child_count from the
    /// LookupResult. The crate's id is stable across calls within
    /// the same FS, so the snapshot survives any number of
    /// subsequent reads / writes from the same caller.
    u32 duetfs_block_handle;
    u32 duetfs_node_id;
    u32 duetfs_kind;
    u32 duetfs_size_bytes;
    u32 duetfs_child_count;
    /// RamVol-backed nodes — the absolute in-volume path snapshot
    /// (e.g. "/run/foo" or "/tmp/bar"). RamVol is path-addressed and its node
    /// structs are module-private, so the path IS the stable
    /// handle; reads re-resolve via fs::RamVolRead/Stat. NUL-term.
    char ramvol_path[256];
    /// ext4-backed nodes — mount block_handle + on-disk inode number
    /// (a stable handle), plus a size / is-dir snapshot. Reads
    /// re-derive the InodeInfo via `ext4::Ext4ReadInode` then stream
    /// through `ext4::Ext4ReadFile`.
    u32 ext4_block_handle;
    u32 ext4_inode;
    u64 ext4_size_bytes;
    bool ext4_is_dir;
    /// NTFS-backed nodes — mount block_handle + MFT record reference
    /// (a stable handle), plus a size / is-dir snapshot. Reads
    /// re-read the record via `ntfs::NtfsReadMftRecord`, resolve $DATA
    /// via `ntfs::NtfsResolveData`, then stream `ntfs::NtfsReadFile`.
    u32 ntfs_block_handle;
    u64 ntfs_mft_reference;
    u64 ntfs_size_bytes;
    bool ntfs_is_dir;
    /// exFAT-backed nodes — volume REGISTRY INDEX (mirrors
    /// `fat32_volume_idx`; indexes `fs::exfat::ExfatVolumeByIndex`) plus
    /// a snapshotted root-directory `DirEntry`. Root directory only —
    /// exFAT has no subdirectory recursion (see fs/exfat.h). Reads
    /// re-walk the FAT chain via `exfat::ExfatReadAt`.
    u32 exfat_volume_idx;
    exfat::DirEntry exfat_entry;
};

/// True when `n` is a real resolved node (backend != Invalid).
bool VfsNodeIsValid(const VfsNode& n);

/// True when `n` represents a directory in its backend.
bool VfsNodeIsDir(const VfsNode& n);

/// True when `n` represents a regular file in its backend.
bool VfsNodeIsFile(const VfsNode& n);

/// Size of a file-backed node, 0 for directories / invalid nodes.
u64 VfsNodeSize(const VfsNode& n);

/// Standard POSIX `NAME_MAX`: maximum length in bytes of a single VFS path
/// component (excluding the terminating NUL).
inline constexpr u32 kVfsNameMax = 255;

/// Extract the next `/`-delimited path component starting at `*cursor` into
/// `out_comp[0..kVfsNameMax]` (always NUL-terminated). Skips redundant `/`
/// separators. On end-of-string, writes `out_comp[0] = '\0'`, sets
/// `*out_len = 0`, and returns true. Rejects null pointers or any component
/// longer than `kVfsNameMax` (255) bytes by returning false without silently
/// truncating.
inline bool VfsExtractPathComponent(const char** cursor, char out_comp[kVfsNameMax + 1], u32* out_len)
{
    if (cursor == nullptr || *cursor == nullptr || out_comp == nullptr || out_len == nullptr)
    {
        return false;
    }
    const char* p = *cursor;
    while (*p == '/')
    {
        ++p;
    }
    if (*p == '\0')
    {
        out_comp[0] = '\0';
        *out_len = 0;
        *cursor = p;
        return true;
    }
    u32 ci = 0;
    while (*p != '\0' && *p != '/')
    {
        if (ci >= kVfsNameMax)
        {
            out_comp[0] = '\0';
            *out_len = 0;
            return false;
        }
        out_comp[ci++] = *p++;
    }
    out_comp[ci] = '\0';
    while (*p == '/')
    {
        ++p;
    }
    *cursor = p;
    *out_len = ci;
    return true;
}

/// True iff every `/`-delimited component in `path` (bounded by `path_max`)
/// has length <= `kVfsNameMax` (255) bytes.
inline bool VfsPathComponentsWithinMax(const char* path, u64 path_max)
{
    if (path == nullptr || path_max == 0)
    {
        return false;
    }
    u64 i = 0;
    while (i < path_max && path[i] != '\0')
    {
        while (i < path_max && path[i] == '/')
        {
            ++i;
        }
        if (i >= path_max || path[i] == '\0')
        {
            break;
        }
        const u64 start = i;
        while (i < path_max && path[i] != '\0' && path[i] != '/')
        {
            ++i;
        }
        if (i - start > kVfsNameMax)
        {
            return false;
        }
    }
    return true;
}

/// True when `path` (bounded by `path_max`) contains any `".."` path
/// component (leading `../`, middle `/../`, trailing `/..`, or bare `..`).
/// Shared by `VfsMountResolveVisible`, `VfsResolve`, and hosted tests so
/// mounted backends never receive unresolved parent-directory traversals.
inline bool VfsPathHasTraversal(const char* path, u64 path_max)
{
    if (path == nullptr || path_max == 0)
    {
        return false;
    }
    u64 i = 0;
    while (i < path_max && path[i] != '\0')
    {
        while (i < path_max && path[i] == '/')
        {
            ++i;
        }
        if (i >= path_max || path[i] == '\0')
        {
            break;
        }
        const u64 comp_start = i;
        while (i < path_max && path[i] != '\0' && path[i] != '/')
        {
            ++i;
        }
        const u64 comp_len = i - comp_start;
        if (comp_len == 2 && path[comp_start] == '.' && path[comp_start + 1] == '.')
        {
            return true;
        }
    }
    return false;
}

/// Root-jailed POSIX path canonicalizer.
/// Resolves `raw_path` (anchored against `cwd` when relative) into an absolute
/// NUL-terminated path in `out` (capacity `out_cap`):
///   - collapses repeated '/'
///   - drops '.' components
///   - pops one component on '..', clamping at '/' so traversal can NEVER
///     escape the caller's jail root (`Process::root`)
/// Returns false on null/empty input, nesting overflow (>64 segments), or
/// output buffer overflow.
inline bool VfsCanonicalizePath(const char* cwd, const char* raw_path, char* out, u64 out_cap)
{
    if (raw_path == nullptr || raw_path[0] == '\0' || out == nullptr || out_cap < 2)
    {
        return false;
    }

    constexpr u32 kMaxDepth = 64;
    u64 seg_pos[kMaxDepth];
    u32 depth = 0;
    u64 out_len = 0;

    auto push_path = [&](const char* src) -> bool
    {
        if (src == nullptr)
        {
            return true;
        }
        u64 i = 0;
        while (src[i] != '\0')
        {
            while (src[i] == '/')
            {
                ++i;
            }
            if (src[i] == '\0')
            {
                break;
            }
            const u64 start = i;
            while (src[i] != '\0' && src[i] != '/')
            {
                ++i;
            }
            const u64 len = i - start;
            if (len == 1 && src[start] == '.')
            {
                continue;
            }
            if (len == 2 && src[start] == '.' && src[start + 1] == '.')
            {
                if (depth > 0)
                {
                    --depth;
                    out_len = seg_pos[depth];
                }
                continue;
            }
            if (depth >= kMaxDepth)
            {
                return false;
            }
            if (out_len + 1 + len >= out_cap)
            {
                return false;
            }
            seg_pos[depth++] = out_len;
            out[out_len++] = '/';
            for (u64 k = 0; k < len; ++k)
            {
                out[out_len++] = src[start + k];
            }
        }
        return true;
    };

    if (raw_path[0] != '/')
    {
        if (cwd != nullptr && cwd[0] != '\0')
        {
            if (!push_path(cwd))
            {
                return false;
            }
        }
    }
    if (!push_path(raw_path))
    {
        return false;
    }
    if (out_len == 0)
    {
        out[0] = '/';
        out[1] = '\0';
    }
    else
    {
        out[out_len] = '\0';
    }
    return true;
}

/// Canonicalize `raw_path` (against `cwd` when relative) and expand symlinks
/// visible from `root` (RamVol + DuetFS) up to `max_depth` (clamped <= 8).
/// Every symlink expansion is re-canonicalized root-jailed to `root`.
/// Sets `*out_loop = true` when the symlink hop bound is exceeded.
bool VfsResolvePathFollowingSymlinks(const RamfsNode* root, const char* cwd, const char* raw_path,
                                     char* resolved_path_out, u64 resolved_path_cap, bool follow_final = true,
                                     u32 max_depth = 8, bool* out_loop = nullptr);

/// True when `mount_point` may be crossed from `root`. The trusted
/// boot root owns the global mount namespace; sandbox/custom roots
/// only see mounts whose mount point is explicitly materialised as a
/// ramfs directory inside that root. This keeps mount visibility as a
/// namespace policy instead of baking synthetic mount directories into
/// the immutable ramfs tree.
bool VfsMountVisibleFromRoot(const RamfsNode* root, const char* mount_point);

/// Format the canonical FAT-style auto-mount point for a volume index
/// (`/disk/<idx>`). Returns false when the destination is null, too
/// small, or the decimal index cannot fit. Kept beside mount visibility
/// so direct FAT32 paths and routing-layer paths use the same spelling.
bool VfsFormatDiskMountPoint(u32 idx, char* dst, u64 dst_cap);

/// Resolve `path` to the longest visible non-ramfs mount for `root`.
/// Hidden mount points are skipped instead of shadowing shorter
/// visible mounts or root-local ramfs paths. `path_max` bounds the
/// scan exactly like `VfsLookup`; the resolver never walks past it
/// looking for a NUL. `out_subpath` receives the in-mount absolute
/// tail (`/` when `path == mount_point`).
const MountEntry* VfsMountResolveVisible(const RamfsNode* root, const char* path, u64 path_max,
                                         const char** out_subpath);

/// Cross-mount path resolver. Walks `path` starting from `root`
/// (a ramfs root, typically `Process::root`). When the path's
/// longest visible mount-prefix matches a non-ramfs mount, the
/// resolver dispatches to that backend's lookup with the in-mount
/// subpath. Hidden global mounts are ignored for this root, so they
/// do not shadow shorter visible mounts or root-local ramfs files.
/// Returns a `VfsNode` with `backend = Invalid` on miss / malformed
/// path.
///
/// Same path-resolution rules as `VfsLookup` — leading-slash
/// optional, `..` rejected, `.` skipped, empty components
/// tolerated. The mount-prefix check considers the path verbatim
/// (it does NOT chase ramfs symlinks first), but the per-process
/// namespace gate still decides whether that global mount is visible
/// to this root.
///
/// Ramfs mounts in the registry are ignored by the dispatcher —
/// the explicit `root` argument is authoritative for the ramfs
/// view (so sandbox roots stay sandbox roots even when any global
/// mount is registered).
VfsNode VfsResolve(const RamfsNode* root, const char* path, u64 path_max);

/// Cross-mount resolver self-test. Runs AFTER FAT32 auto-mount
/// has registered each probed volume (`/disk/<idx>` mount points
/// with `FsType::Fat32`). Asserts a `/disk/0/HELLO.TXT` resolve
/// hits the FAT32 backend, surfaces the right size, and that
/// missing paths under the same mount return Invalid. SKIPs
/// gracefully on systems with no FAT32 volume so the test stays
/// no-op on QEMU runs without an attached disk image.
void VfsResolveCrossMountSelfTest();

} // namespace duetos::fs
