#pragma once

#include "fs/mount.h"
#include "fs/quota.h"
#include "fs/vfs.h"
#include "util/types.h"

/*
 * DuetOS — VFS / DuetFS / FAT32 / exFAT Quota Chokepoint Bridge.
 *
 * Bridges `duetos::fs` mount / backend identities (`VfsBackend` / `FsType` +
 * backend handle) to the freestanding `duetos::fs::quota` accounting engine,
 * provides atomic two-phase reservation chokepoints for `vfs.cpp` write,
 * create, truncate/shrink, unlink, and chown paths, and formats deterministic
 * `quota` / `quota -v` diagnostic reports without heap or STL dependencies.
 *
 * Design invariants:
 *   - Fixed static mount-binding table (`kQuotaMaxVolumes = 16`); zero heap
 *     allocations, zero STL headers, no float/double, stack frames < 2048 B.
 *   - Overflow-safe byte-to-block conversion (`QuotaBytesToBlocks`) works for
 *     all `bytes` up to `UINT64_MAX` and any non-zero `block_size`.
 *   - Two-phase write/create lifecycle (`Pre` -> `Commit` | `Abort`) guarantees
 *     zero leaked blocks or inodes when a backend I/O operation fails or writes
 *     fewer bytes than reserved.
 *   - Lock discipline: the bridge table lock (`g_bridge_lock`) is NEVER held
 *     across calls into `duetos::fs::quota`, `SerialWrite`, or `KBP_PROBE_V`.
 *
 * Context: kernel (and host unit tests with DUETOS_HOST_TEST / DUETOS_HOSTED_TEST).
 */

namespace duetos::fs::quota
{

inline constexpr u32 kQuotaDefaultBlockSize = 4096u;
inline constexpr u32 kQuotaMountLabelMax = 64u;

// Negative POSIX/Linux-compatible errno constants returned by `QuotaMapStatusToErr`.
inline constexpr i64 kQuotaErrOk = 0;
inline constexpr i64 kQuotaErrNoEnt = -2;   ///< -ENOENT
inline constexpr i64 kQuotaErrIo = -5;      ///< -EIO
inline constexpr i64 kQuotaErrNoMem = -12;  ///< -ENOMEM
inline constexpr i64 kQuotaErrInval = -22;  ///< -EINVAL
inline constexpr i64 kQuotaErrNoSpc = -28;  ///< -ENOSPC
inline constexpr i64 kQuotaErrRange = -34;  ///< -ERANGE
inline constexpr i64 kQuotaErrDquot = -122; ///< -EDQUOT

/// Bidirectional mount-to-quota-volume binding entry.
struct QuotaMountBinding
{
    VfsBackend backend;
    FsType fs_type;
    u32 handle;     ///< Backend volume/block handle (DuetFS block_handle, FAT32/exFAT vol_idx, etc.)
    u32 volume_id;  ///< Registered `duetos::fs::quota` volume ID
    u32 block_size; ///< Allocation block/cluster size in bytes (must be > 0)
    bool enforced;  ///< True when quota limits are enforced; false for unenforced/bypass mounts
    bool in_use;
    char mount_label[kQuotaMountLabelMax]; ///< NUL-terminated filesystem/mount label for CLI reports
};

/// Two-phase quota reservation handle returned by `QuotaPreWrite` and
/// `QuotaPreCreate` and settled by `QuotaCommit*` or `QuotaAbort*`.
struct QuotaReservation
{
    u32 volume_id;
    u32 uid;
    u64 reserved_blocks;
    u64 reserved_inodes;
    bool active;
};

// =====================================================================
// Backend / Status / Unit Helpers
// =====================================================================

/// Translate `FsType` into its corresponding `VfsBackend`.
/// Returns false if `out_backend == nullptr` or `fs_type` is unrecognized.
bool QuotaBackendFromFsType(FsType fs_type, VfsBackend* out_backend);

/// Translate `VfsBackend` into its corresponding `FsType`.
/// Returns false if `out_fs_type == nullptr` or `backend == VfsBackend::Invalid`.
bool QuotaFsTypeFromBackend(VfsBackend backend, FsType* out_fs_type);

/// Static `.rodata` name for `VfsBackend`.
const char* QuotaBackendName(VfsBackend backend);

/// Static `.rodata` name for `FsType`.
const char* QuotaFsTypeName(FsType fs_type);

/// Overflow-safe ceiling division converting byte count to block count.
/// Returns `0` when `bytes == 0` or `block_size == 0`.
u64 QuotaBytesToBlocks(u64 bytes, u32 block_size);

/// Map `QuotaStatus` to negative POSIX/Linux errno (`0`, `-EDQUOT`, `-ENOSPC`,
/// `-EINVAL`, `-ENOENT`, `-ENOMEM`, `-ERANGE`, `-EIO`).
i64 QuotaMapStatusToErr(QuotaStatus status);

// =====================================================================
// Mount Binding Registry (up to `kQuotaMaxVolumes`)
// =====================================================================

/// Register a mount binding mapping `(backend, handle)` <-> `volume_id`.
/// Rejects `VfsBackend::Invalid`, `kQuotaInvalidVolumeId`, `block_size == 0`,
/// or duplicate `(backend, handle)` / `volume_id` with `InvalidArg`.
/// Returns `TableFull` when all `kQuotaMaxVolumes` slots are occupied.
/// If `mount_label` is null or empty, synthesizes `"<backend>:<handle>"`.
[[nodiscard]] QuotaStatus QuotaBridgeRegisterMount(VfsBackend backend, u32 handle, u32 volume_id, u32 block_size,
                                                   bool enforced, const char* mount_label = nullptr);

/// Overload accepting `FsType` (translates to `VfsBackend` and delegates).
[[nodiscard]] QuotaStatus QuotaBridgeRegisterMount(FsType fs_type, u32 handle, u32 volume_id, u32 block_size,
                                                   bool enforced, const char* mount_label = nullptr);

/// Unregister the mount binding for `(backend, handle)`.
/// Does not remove the underlying volume from `duetos::fs::quota`.
[[nodiscard]] QuotaStatus QuotaBridgeUnregisterMount(VfsBackend backend, u32 handle);

/// Overload accepting `FsType`.
[[nodiscard]] QuotaStatus QuotaBridgeUnregisterMount(FsType fs_type, u32 handle);

/// Unregister the mount binding for `volume_id`.
[[nodiscard]] QuotaStatus QuotaBridgeUnregisterVolume(u32 volume_id);

/// Look up the quota `volume_id` bound to `(backend, handle)`.
/// When found and non-null, writes `block_size` and `enforced` to the output
/// pointers. On miss, returns `kQuotaInvalidVolumeId` (and zeroes non-null outputs).
u32 QuotaBridgeLookupVolumeId(VfsBackend backend, u32 handle, u32* out_block_size = nullptr,
                              bool* out_enforced = nullptr);

/// Overload accepting `FsType`.
u32 QuotaBridgeLookupVolumeId(FsType fs_type, u32 handle, u32* out_block_size = nullptr, bool* out_enforced = nullptr);

/// Snapshot the binding for `volume_id` into `*out`.
[[nodiscard]] QuotaStatus QuotaBridgeLookupByVolumeId(u32 volume_id, QuotaMountBinding* out);

/// Snapshot the binding for `(backend, handle)` into `*out`.
[[nodiscard]] QuotaStatus QuotaBridgeLookupBinding(VfsBackend backend, u32 handle, QuotaMountBinding* out);

/// Update the `enforced` policy flag on an existing bound `volume_id`.
[[nodiscard]] QuotaStatus QuotaBridgeSetEnforced(u32 volume_id, bool enforced);

/// Number of currently active mount bindings.
u32 QuotaBridgeMountCount();

/// Clear all mount bindings (does not touch `duetos::fs::quota` tables).
void QuotaBridgeResetAll();

// =====================================================================
// Atomic Two-Phase VFS Quota Chokepoints
// =====================================================================

/// Phase 1 of a VFS write/truncate operation.
/// Computes the overflow-safe block delta between `old_size_bytes` and
/// `new_size_bytes` aligned up by `block_size`. Never charges when shrinking or
/// unchanged (`new_blocks <= old_blocks`); charges growth via `QuotaCharge`.
/// When the mount binding for `volume_id` has `enforced == false`, succeeds
/// with an inactive zero reservation so `Commit`/`Abort` become clean no-ops.
[[nodiscard]] QuotaStatus QuotaPreWrite(u32 volume_id, u32 uid, u64 old_size_bytes, u64 new_size_bytes, u32 block_size,
                                        u64 now_tick, QuotaReservation* out_res);

/// Phase 2 (success) of a VFS write/truncate operation.
/// Reconciles actual `final_size_bytes` against `old_size_bytes` plus the
/// pre-reserved blocks in `*res`:
///   - short write (`actual_growth < reserved`): releases unused reservation
///   - truncate/shrink (`final_blocks < old_blocks`): releases reserved + shrunk blocks
///   - extra growth (`actual_growth > reserved`): charges additional delta blocks
/// Clears `res->active` upon successful settlement.
[[nodiscard]] QuotaStatus QuotaCommitWrite(QuotaReservation* res, u64 final_size_bytes, u64 old_size_bytes,
                                           u32 block_size, u64 now_tick);

/// Phase 2 (failure) of a VFS write operation.
/// Rolls back any blocks reserved by `QuotaPreWrite` and clears `res->active`.
/// Idempotent on inactive reservations.
[[nodiscard]] QuotaStatus QuotaAbortWrite(QuotaReservation* res);

/// Phase 1 of a VFS file/node creation operation.
/// Atomically charges `1` inode plus `QuotaBytesToBlocks(initial_bytes, block_size)`
/// blocks via `QuotaCharge`. Fails closed with zero mutation if either bound fails.
[[nodiscard]] QuotaStatus QuotaPreCreate(u32 volume_id, u32 uid, u64 initial_bytes, u32 block_size, u64 now_tick,
                                         QuotaReservation* out_res);

/// Phase 2 (success) of a VFS create operation.
/// Finalizes the reservation (blocks and inode stay charged) and clears `res->active`.
[[nodiscard]] QuotaStatus QuotaCommitCreate(QuotaReservation* res);

/// Phase 2 (failure) of a VFS create operation.
/// Releases the pre-charged inode and initial blocks on backend create failure.
[[nodiscard]] QuotaStatus QuotaAbortCreate(QuotaReservation* res);

/// Release `1` inode and `QuotaBytesToBlocks(freed_bytes, block_size)` blocks
/// after a VFS unlink removes a file.
[[nodiscard]] QuotaStatus QuotaOnUnlink(u32 volume_id, u32 uid, u64 freed_bytes, u32 block_size);

/// Atomically transfer ownership of `1` inode and `QuotaBytesToBlocks(file_bytes, block_size)`
/// blocks from `old_uid` to `new_uid` via `QuotaTransferUid`.
[[nodiscard]] QuotaStatus QuotaOnChown(u32 volume_id, u32 old_uid, u32 new_uid, u64 file_bytes, u32 block_size,
                                       u64 now_tick);

// =====================================================================
// Shell / CLI Reporter (`quota` / `quota -v`)
// =====================================================================

/// Format a deterministic per-UID quota report (`Filesystem`, `blocks`, `soft`,
/// `hard`, `grace`, `inodes`, `[OVER_SOFT]`, `[GRACE_EXPIRED]`, `[HARD_AT_LIMIT]`)
/// into `out_buf` (always NUL-terminated when `out_cap > 0`).
/// When `verbose` is true, appends volume/backend/block_size/enforcement metadata.
/// Returns bytes written (excluding NUL), or `0` on invalid arguments or untracked volume.
u32 QuotaFormatReport(u32 volume_id, u32 uid, bool verbose, char* out_buf, u32 out_cap, u64 now_tick = 0ull);

/// Format a deterministic single-line volume quota summary (`Filesystem`,
/// `volume`, `backend`, `block_size`, `enforced`, `blocks`, `inodes`, `grace`)
/// into `out_buf` (always NUL-terminated when `out_cap > 0`).
/// Returns bytes written (excluding NUL), or `0` on invalid arguments or untracked volume.
u32 QuotaFormatVolumeSummary(u32 volume_id, char* out_buf, u32 out_cap);

// =====================================================================
// Boot-Time Self-Test
// =====================================================================

/// Boot-time self-test exercising mount binding, two-phase write/abort/shrink,
/// create/abort/unlink, chown transfer, `quota -v` formatting, and overflow safety
/// using an isolated synthetic volume ID. Emits a single-line serial verdict.
void QuotaBridgeSelfTest();

} // namespace duetos::fs::quota
