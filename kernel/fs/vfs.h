#pragma once

#include "util/types.h"
#include "fs/quota_hooks.h"
#include "fs/exfat.h"
#include "fs/fat32.h"
#include "fs/path_limits.h"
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

namespace duetos::core
{
struct Process;
}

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
    Smb2 = 8,   ///< SMB2/SMB3 network share; net::smb2::*
    Nfs3 = 9,   ///< ONC-RPC v2 / NFSv3 network export; net::nfs::*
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
    /// Permission bits from the same LookupResult, valid when
    /// `duetfs_mode_known`, so a stat reads the mode without a second
    /// volume open. Not known where the resolver had no lookup to take it
    /// from (a subtree-jailed walk ending on a file, a copied jail root):
    /// readers then ask `duetfs::DuetFsNodeModeOr`.
    u32 duetfs_mode;
    bool duetfs_mode_known;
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
    u16 ntfs_sequence; // MFT sequence number (incarnation) of ntfs_mft_reference
    u64 ntfs_size_bytes;
    bool ntfs_is_dir;
    /// exFAT-backed nodes — volume REGISTRY INDEX (mirrors
    /// `fat32_volume_idx`) plus a snapshotted `DirEntry`. The slot can hold
    /// another disk by the time of a read, so readers go through
    /// `exfat::ExfatReadAtPinned` with `expected_mount_incarnation`.
    u32 exfat_volume_idx;
    exfat::DirEntry exfat_entry;
    /// SMB2/SMB3-backed nodes — mount registry handle (opaque, generation-tagged)
    /// plus snapshotted size and directory flag. Canonical share-relative path
    /// lives in `backend_path`.
    u32 smb2_mount_handle;
    u64 smb2_size_bytes;
    bool smb2_is_dir;
    bool smb2_read_only;
    /// NFSv3-backed nodes — mount registry handle (opaque, generation-tagged)
    /// plus snapshotted size and directory flag. Canonical export-relative path
    /// lives in `backend_path`.
    u32 nfs_mount_handle;
    u64 nfs_size_bytes;
    bool nfs_is_dir;
    bool nfs_read_only;
    /// Canonical volume-relative absolute path within this node's backend
    /// (e.g. "/", "/SANDBOX", "/sub/dir"; for RamVol mirrors `ramvol_path`).
    /// Populated by mount/VFS lookups so subtree-rooted path mapping and
    /// mutations stay strictly confined to this node's subtree.
    char backend_path[256];
    /// Pinned mount identity carried from MountEntry into VfsNode (0 = unpinned):
    /// block generation (FAT32 / DuetFS) and FAT32 Volume::mount_incarnation or
    /// exFAT mount epoch (a resolved exFAT node always has one). On ext4 and NTFS
    /// the generation is Volume::block_generation as the lookup began: a reader
    /// compares it with the volume's after each read.
    u32 expected_block_generation;
    u64 expected_mount_incarnation;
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
inline constexpr u32 kVfsNameMax = kVfsMaxComponentLen;

/// Backend-neutral directory entry returned by `VfsListDir`.
struct VfsDirEntry
{
    char name[kVfsNameMax + 1];
    u64 size_bytes;
    bool is_dir;
};

/// Enumerate directory entries from a resolved `VfsNode` directory.
/// Currently dispatches `VfsBackend::Ramfs`, `VfsBackend::Smb2`, and
/// `VfsBackend::Nfs3`. Returns entry count written (clamped to `max_entries`),
/// or `-1` on error / non-directory / unsupported backend.
i32 VfsListDir(const VfsNode& dir_node, VfsDirEntry* out_entries, u32 max_entries);

/// Resolve `path` from `root` via `VfsResolve` and enumerate its directory entries.
i32 VfsListDir(const RamfsNode* root, const char* path, u64 path_max, VfsDirEntry* out_entries, u32 max_entries);

/// Read up to `max_bytes` from a resolved regular-file `VfsNode` starting at `offset`.
/// Dispatches `VfsBackend::Ramfs`, `VfsBackend::Smb2`, and `VfsBackend::Nfs3`.
/// Returns bytes read, or `-1` on error / non-file / unsupported backend.
i64 VfsReadNode(const VfsNode& file_node, u64 offset, u8* out_buf, usize max_bytes);

/// Write `len` bytes to a resolved regular-file `VfsNode` starting at `offset`.
/// Dispatches `VfsBackend::Smb2` and `VfsBackend::Nfs3`. Returns bytes
/// written, or `-1` on error / read-only / unsupported backend.
i64 VfsWriteNode(const VfsNode& file_node, u64 offset, const u8* data, usize len);

/// Two-phase quota write reservation state shared between `VfsWriteNode` and
/// the live regular-file mutation paths (`syscall_io.cpp`, `syscall_file.cpp`,
/// `syscall_fs_mut.cpp`). Defined here without including `fs/quota_bridge.h`
/// or `sched/sched.h` to avoid circular headers.
///
/// Lock order (when enforced):
///   `position_lock` -> `g_linux_append_mutex` -> `g_vfs_quota_locks[slot]`
///   -> leaf/backend locks (`g_bridge_lock`, `g_quota_lock`, `g_ram_lock`,
///   DuetFS / FAT32 / SMB2 / NFS mutexes).
struct VfsQuotaWriteState
{
    u32 volume_id;
    u32 uid;
    u32 block_size;
    u32 lock_slot;
    u64 reserved_blocks;
    u64 reserved_inodes;
    u64 now_tick;
    bool lock_held;
    bool active;
};

/// True iff `(backend, handle)` has an active, enforced binding in QuotaBridge.
bool VfsQuotaIsEnforced(VfsBackend backend, u32 handle);

/// Acquire the per-volume quota mutation mutex iff `(backend, handle)` is
/// bound and enforced (re-checked under the mutex). Returns true with
/// `out_state->lock_held == true` when enforced; returns false with no lock
/// held when unbound or unenforced. Caller must read live `old_size_bytes`
/// strictly AFTER this returns true, then call `VfsQuotaReserveLocked` and
/// settle with `VfsQuotaFinishWrite` (or `VfsQuotaWriteGuard`).
bool VfsQuotaLockForWrite(VfsBackend backend, u32 handle, VfsQuotaWriteState* out_state);

/// Reserve quota growth for a write/truncate while holding the lock acquired
/// by `VfsQuotaLockForWrite`. Charges caller `fs_uid` (GAP: RamVol and FAT32
/// store no per-file owner UID). Returns `0` when allowed, or a negative POSIX
/// errno (`-EDQUOT`, `-ENOSPC`, `-ENOENT`, `-EINVAL`, etc.).
i64 VfsQuotaReserveLocked(const core::Process* proc, u64 old_size_bytes, u64 new_size_bytes, VfsQuotaWriteState* state);

/// Settle a reservation and release any lock held in `*state`. When
/// `succeeded` is false, aborts and rolls back all reserved blocks; otherwise
/// reconciles `final_size_bytes` against `old_size_bytes` (releasing unused
/// blocks on short write or shrink). Logs non-Ok commit/abort statuses instead
/// of discarding them. Safe and idempotent on unlocked/inactive state.
i64 VfsQuotaFinishWrite(VfsQuotaWriteState* state, bool succeeded, u64 final_size_bytes, u64 old_size_bytes);

/// RAII wrapper around `VfsQuotaWriteState` guaranteeing lock release and
/// reservation abort on any early exit.
class VfsQuotaWriteGuard
{
  public:
    VfsQuotaWriteGuard() = default;
    ~VfsQuotaWriteGuard() { (void)VfsQuotaFinishWrite(&state_, false, 0u, 0u); }

    VfsQuotaWriteGuard(const VfsQuotaWriteGuard&) = delete;
    VfsQuotaWriteGuard& operator=(const VfsQuotaWriteGuard&) = delete;
    VfsQuotaWriteGuard(VfsQuotaWriteGuard&&) = delete;
    VfsQuotaWriteGuard& operator=(VfsQuotaWriteGuard&&) = delete;

    bool Lock(VfsBackend backend, u32 handle) { return VfsQuotaLockForWrite(backend, handle, &state_); }
    bool Locked() const { return state_.lock_held; }
    i64 Reserve(const core::Process* proc, u64 old_size_bytes, u64 new_size_bytes)
    {
        return VfsQuotaReserveLocked(proc, old_size_bytes, new_size_bytes, &state_);
    }
    i64 Commit(u64 final_size_bytes, u64 old_size_bytes)
    {
        return VfsQuotaFinishWrite(&state_, true, final_size_bytes, old_size_bytes);
    }
    i64 Abort() { return VfsQuotaFinishWrite(&state_, false, 0u, 0u); }

  private:
    VfsQuotaWriteState state_{};
};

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

/// True when `path` (bounded by `path_max`) resolves to the root itself
/// (empty, only `'/'`, or only `'.'` components). Returns false if null,
/// zero `path_max`, contains `".."`, or has any non-dot component.
inline bool VfsPathIsRootOrDotOnly(const char* path, u64 path_max)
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
        const u64 len = i - start;
        if (!(len == 1 && path[start] == '.'))
        {
            return false;
        }
    }
    return true;
}

/// Strictly join a canonical subtree base `root_rel` (must start with `'/'`,
/// e.g. `"/"` or `"/sandbox"`) with a caller-supplied path `rel_path` (bounded
/// by `rel_path_max`), writing a canonical NUL-terminated path into `out`.
///
/// Jail invariants:
///   - Paths starting with `'/'` resolve RELATIVE to `root_rel` (never jump
///     back to the volume root).
///   - ANY `".."` component in `root_rel` or `rel_path` is REJECTED (returns
///     false) so resolution can never climb above `root_rel`.
///   - `'.'` and redundant `'/'` separators are skipped.
///   - Any component exceeding `kVfsNameMax` (255) bytes is REJECTED.
///   - Buffer overflow returns false without truncating silently.
inline bool VfsJoinSubtreePath(const char* root_rel, const char* rel_path, u64 rel_path_max, char* out, u64 out_cap)
{
    if (root_rel == nullptr || root_rel[0] != '/' || rel_path == nullptr || rel_path_max == 0 || out == nullptr ||
        out_cap < 2)
    {
        return false;
    }
    if (VfsPathHasTraversal(root_rel, 4096u) || VfsPathHasTraversal(rel_path, rel_path_max))
    {
        return false;
    }
    if (!VfsPathComponentsWithinMax(root_rel, 4096u) || !VfsPathComponentsWithinMax(rel_path, rel_path_max))
    {
        return false;
    }

    u64 out_len = 0;
    auto append_components = [&](const char* src, u64 max_len) -> bool
    {
        u64 i = 0;
        while (i < max_len && src[i] != '\0')
        {
            while (i < max_len && src[i] == '/')
            {
                ++i;
            }
            if (i >= max_len || src[i] == '\0')
            {
                break;
            }
            const u64 start = i;
            while (i < max_len && src[i] != '\0' && src[i] != '/')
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
                return false;
            }
            if (len > kVfsNameMax)
            {
                return false;
            }
            if (out_len + 1 + len >= out_cap)
            {
                return false;
            }
            out[out_len++] = '/';
            for (u64 k = 0; k < len; ++k)
            {
                out[out_len++] = src[start + k];
            }
        }
        return true;
    };

    if (!append_components(root_rel, 4096u) || !append_components(rel_path, rel_path_max))
    {
        out[0] = '\0';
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

/// True iff `path` (bounded by `path_max`) targets one of the kernel-embedded
/// system prefixes (`/bin`, `/lib`, `/efi`, `/proc`, `/sys`) eligible for
/// explicit ramfs fallback when a DuetFS global root pivot opts into embedded
/// fallback.
inline bool VfsIsEmbeddedFallbackPath(const char* path, u64 path_max)
{
    if (path == nullptr || path_max == 0 || path[0] != '/')
    {
        return false;
    }
    auto match_prefix = [&](const char* pfx) -> bool
    {
        u64 i = 0;
        while (pfx[i] != '\0')
        {
            if (i >= path_max || path[i] != pfx[i])
            {
                return false;
            }
            ++i;
        }
        return i >= path_max || path[i] == '\0' || path[i] == '/';
    };
    return match_prefix("/bin") || match_prefix("/lib") || match_prefix("/efi") || match_prefix("/proc") ||
           match_prefix("/sys");
}

/// Construct a `VfsNode` wrapping a `RamfsNode*` (Invalid if null).
inline VfsNode VfsNodeFromRamfs(const RamfsNode* node)
{
    VfsNode out{};
    if (node == nullptr)
    {
        out.backend = VfsBackend::Invalid;
        return out;
    }
    out.backend = VfsBackend::Ramfs;
    out.ramfs = node;
    out.backend_path[0] = '/';
    out.backend_path[1] = '\0';
    return out;
}

/// Backend + volume-relative path target produced by `VfsMapPathFromNode` /
/// `VfsMapPathForProcess` for open / stat / create / mkdir / unlink / rename
/// operations where the leaf entry may not exist yet.
struct VfsBackendTarget
{
    VfsBackend backend;
    u32 handle;                     ///< Fat32 vol idx, DuetFs/Ext4/Ntfs block_handle, Exfat vol idx
    bool read_only;                 ///< true when the matched mount or backend is read-only
    bool custom_root;               ///< true when resolved under a custom per-process VfsNode jail
    u32 expected_block_generation;  ///< non-zero: pinned block generation (FAT32 / DuetFS)
    u64 expected_mount_incarnation; ///< non-zero: pinned FAT32 mount_incarnation / exFAT mount epoch
    char backend_path[256];         ///< Canonical volume-relative path (or full RamVol path)
};

/// Canonicalize `raw_path` (against `cwd` when relative) and expand symlinks
/// visible from `root` (RamVol + DuetFS) up to `max_depth` (clamped <= 8).
/// Every symlink expansion is re-canonicalized root-jailed to `root`.
/// Sets `*out_loop = true` when the symlink hop bound is exceeded.
bool VfsResolvePathFollowingSymlinks(const RamfsNode* root, const char* cwd, const char* raw_path,
                                     char* resolved_path_out, u64 resolved_path_cap, bool follow_final = true,
                                     u32 max_depth = 8, bool* out_loop = nullptr);

/// Process-root-aware twin of `VfsResolvePathFollowingSymlinks`. Expands
/// RamVol and DuetFS symlinks strictly inside `proc`'s effective namespace
/// root (custom `VfsNode` jail, pivoted global root, or legacy `Process::root`),
/// clamping every expansion at `'/'` so a symlink can never escape the jail.
bool VfsResolvePathFollowingSymlinksForProcess(const core::Process* proc, const char* cwd, const char* raw_path,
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

/// Legacy boot/selftest-only pointer variant of `VfsMountResolveVisibleCopy`.
/// Returns a raw pointer into `g_mounts[]` after dropping `g_mount_table_lock`,
/// so runtime callers racing `VfsUmount` MUST use `VfsMountResolveVisibleCopy`
/// instead (gm:s25:01; enforced by `test-w8-followup-hardening-contract.py`).
const MountEntry* VfsMountResolveVisible(const RamfsNode* root, const char* path, u64 path_max,
                                         const char** out_subpath);

/// Resolve `path` to a coherent value snapshot of the longest visible
/// non-ramfs mount for `root` under `g_mount_table_lock` (via
/// `VfsMountEnumerate`). Hidden mount points are skipped instead of shadowing
/// shorter visible mounts or root-local ramfs paths. `path_max` bounds the
/// scan exactly like `VfsLookup`; `out_subpath` receives the in-mount absolute
/// tail (`/` when `path == mount_point`). Safe against concurrent `VfsUmount`
/// and slot reuse (gm:s25:01).
bool VfsMountResolveVisibleCopy(const RamfsNode* root, const char* path, u64 path_max, MountEntry* out_entry,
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

/// Resolve `path` (bounded by `path_max`) strictly inside the directory subtree
/// rooted at `root_node`. Supports all VFS backends (`Ramfs`, `RamVol`, `Fat32`,
/// `DuetFs`, `Exfat`, `Ext4`, `Ntfs`).
///
/// Strict containment rules:
///   - `root_node` must be a valid directory (`VfsNodeIsValid && VfsNodeIsDir`).
///   - Leading `'/'` resolves relative to `root_node`.
///   - Every `".."` component is rejected (never escapes to a parent directory).
///   - Non-trusted custom roots NEVER traverse global mount table grafts; only
///     `RamfsTrustedRoot()` consults the global mount table and global root
///     pivot rules.
VfsNode VfsResolveFromNode(const VfsNode& root_node, const char* path, u64 path_max);

/// Snapshot `proc`'s effective VFS root. When `proc` has an explicit custom
/// `VfsNode` root installed via `ProcessSetVfsRoot`, writes it to `*out_node`
/// (and sets `*out_ramfs` to `root_node.ramfs` iff Ramfs, else nullptr).
/// Otherwise wraps `proc->root` as a `VfsBackend::Ramfs` node.
bool VfsRootForProcess(const core::Process* proc, VfsNode* out_node, const RamfsNode** out_ramfs = nullptr);

/// Process-root-aware VFS resolver. Resolves `path` against `proc`'s custom
/// `VfsNode` root when installed, or through `VfsResolve(proc->root, ...)`
/// otherwise (honouring global root pivot for `RamfsTrustedRoot()`).
VfsNode VfsResolveForProcess(const core::Process* proc, const char* path, u64 path_max);

/// Map `path` relative to `root_node` into its owning backend + canonical
/// volume-relative path without requiring the leaf entry to exist yet.
/// Rejects invalid/non-directory roots, `".."` traversal, overlong components,
/// and paths that overflow `VfsBackendTarget::backend_path`.
bool VfsMapPathFromNode(const VfsNode& root_node, const char* path, u64 path_max, VfsBackendTarget* out_target);

/// Process-root-aware twin of `VfsMapPathFromNode`. Maps `path` strictly within
/// `proc`'s custom `VfsNode` jail when set, or through visible global mounts +
/// optional global root pivot for legacy ramfs-rooted processes.
bool VfsMapPathForProcess(const core::Process* proc, const char* path, u64 path_max, VfsBackendTarget* out_target);

/// Pivot the global `/` root used by trusted processes (`RamfsTrustedRoot()`)
/// to a valid directory `VfsNode` (e.g. a DuetFS root volume for root-boot).
/// Explicit child mounts in the mount table (`/run`, `/tmp`, `/disk/0`,
/// `/duetfs`, ...) remain reachable on top of the pivoted root, while non-mount
/// paths (`/etc/version`, `/system`, `/bin/...`) resolve against `new_root`.
///
/// Sandboxed ramfs roots (`RamfsSandboxRoot()`) and processes with explicit
/// custom `VfsNode` roots are NEVER affected by the global pivot.
/// When `allow_embedded_fallback` is true, misses under kernel-embedded system
/// prefixes (`/bin`, `/lib`, `/efi`, `/proc`, `/sys`) may fall back to the
/// `.rodata` ramfs tree; default is `false` (strict fail-closed pivot).
/// Returns false and leaves state unchanged if `new_root` is invalid or not a
/// directory.
bool VfsPivotGlobalRoot(const VfsNode& new_root, bool allow_embedded_fallback = false);

/// Clear any active global root pivot, restoring default `RamfsTrustedRoot()`.
void VfsResetGlobalRoot();

/// True iff `VfsPivotGlobalRoot` installed an active non-default global root.
bool VfsHasGlobalRootOverride();

/// Snapshot the active global root override (returns false when none active).
bool VfsGetGlobalRootOverride(VfsNode* out_root, bool* out_allow_embedded_fallback = nullptr);

/// Cross-mount resolver self-test. Runs AFTER FAT32 auto-mount
/// has registered each probed volume (`/disk/<idx>` mount points
/// with `FsType::Fat32`). Asserts a `/disk/0/HELLO.TXT` resolve
/// hits the FAT32 backend, surfaces the right size, and that
/// missing paths under the same mount return Invalid. SKIPs
/// gracefully on systems with no FAT32 volume so the test stays
/// no-op on QEMU runs without an attached disk image.
void VfsResolveCrossMountSelfTest();

} // namespace duetos::fs
