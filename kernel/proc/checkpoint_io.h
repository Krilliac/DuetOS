#pragma once

#include "proc/checkpoint.h"
#include "util/types.h"

#if !defined(DUETOS_HOST_TEST)
#include "sync/spinlock.h"
#endif

/*
 * DuetOS — VFS-Streamed Checkpoint Save/Restore Session Controller.
 *
 * Layered over `duetos::proc::checkpoint` (`kernel/proc/checkpoint.h`):
 *   - `CheckpointIoOps`: stream-oriented storage vtable (`write_at`,
 *     `read_at`, `remove`, `file_size`, `ctx`) decoupling the controller from
 *     concrete VFS implementations (RamFS, DuetFS, FAT32, or host test mocks).
 *   - `CheckpointSessionRegistry`: bounded registry (`kMaxCheckpointSessions = 8`)
 *     with generation-tagged `CheckpointSessionHandle` tokens preventing
 *     stale-handle reuse after deletion.
 *   - Atomic A/B slot write-then-commit:
 *       * Every stage writes to the INACTIVE slot (`<base_path>.s0` or `.s1`)
 *         in bounded chunks (`kCheckpointIoChunkBytes`), reads the written file
 *         back into the caller's work buffer, and verifies header + payload
 *         CRC32 via `CheckpointValidate`.
 *       * Any I/O or CRC failure deletes the temp slot and rolls back cleanly,
 *         leaving the previously committed active slot completely intact.
 *       * Commit atomically flips `active_slot` and removes the superseded
 *         slot outside any lock.
 *   - Pre-restore verification gate:
 *       * Streams the active slot via `read_at`, validates header + payload
 *         CRC32 via `CheckpointValidate` and committed-metadata match BEFORE
 *         decoding, runs `CheckpointDecode`, and gates completion on
 *         `CheckpointVerifyRestoreConsistency` (when expected state is supplied)
 *         or `CheckpointValidateSnapshot`.
 *   - Generation-tagged cleanup/delete (`RemoveSession`) removes backing files
 *     outside locks and tombstones the slot so stale handles are rejected.
 *
 * NOTE: `CheckpointSessionRegistry` (~1.3 KiB) should be allocated in static
 * BSS or host heap, not as a kernel stack local (< 2 KiB stack frame budget).
 *
 * Pure freestanding C++23; safe in both bare-metal kernel and host tests.
 */

namespace duetos::proc::checkpoint
{

inline constexpr u32 kMaxCheckpointSessions = 8u;
inline constexpr u32 kCheckpointPathCap = 96u;
inline constexpr u32 kCheckpointIoChunkBytes = 512u;
inline constexpr u32 kInvalidSessionSlot = 0xFFFFFFFFu;
inline constexpr u8 kInvalidSlotId = 0xFFu;

/// VFS-agnostic stream I/O vtable.
/// - `write_at`: write `len` bytes at `offset` into `path`; returns bytes
///   written (>= 0) on success, or negative error code (< 0) on failure.
/// - `read_at`: read up to `len` bytes at `offset` from `path`; returns bytes
///   read (>= 0) on success, or negative error code (< 0) on failure.
/// - `remove`: delete `path`; returns true if deleted.
/// - `file_size`: query byte length of `path` into `*out_size`; returns true
///   if the file exists.
struct CheckpointIoOps
{
    i64 (*write_at)(void* ctx, const char* path, u64 offset, const u8* data, usize len) = nullptr;
    i64 (*read_at)(void* ctx, const char* path, u64 offset, u8* out_data, usize len) = nullptr;
    bool (*remove)(void* ctx, const char* path) = nullptr;
    bool (*file_size)(void* ctx, const char* path, u64* out_size) = nullptr;
    void* ctx = nullptr;
};

enum class CheckpointIoStatus : u32
{
    Ok = 0u,
    InvalidArg = 1u,
    InvalidOps = 2u,
    RegistryFull = 3u,
    NotFound = 4u,
    StaleGeneration = 5u,
    BadState = 6u,
    PathTooLong = 7u,
    DuplicatePath = 8u,
    BufferTooSmall = 9u,
    EncodeFailed = 10u,
    IoWriteFailed = 11u,
    IoReadFailed = 12u,
    IoSizeFailed = 13u,
    ValidationFailed = 14u,
    CrcMismatch = 15u,
    DecodeFailed = 16u,
    ConsistencyMismatch = 17u,
    /// The requested operation is not implemented (for example capturing a
    /// live process's state through `SYS_CHECKPOINT_OP`).
    Unsupported = 18u,
};

enum class CheckpointSessionState : u32
{
    Free = 0u,
    Created = 1u,
    Staging = 2u,
    Committed = 3u,
    /// `RemoveSession` has invalidated the handle, but backing-file unlinks
    /// (its own, or a still-running stage/commit/abort) are in flight. The
    /// entry keeps its `base_path` reserved so `CreateSession` cannot hand the
    /// same files to a new session; the last unpin turns it `Free`.
    Removing = 4u,
};

struct CheckpointSessionHandle
{
    u32 slot = kInvalidSessionSlot;
    u32 generation = 0u;

    constexpr bool Valid() const { return slot < kMaxCheckpointSessions && generation != 0u; }
};

struct CheckpointSessionInfo
{
    u32 generation = 0u;
    u32 pid = 0u;
    CheckpointSessionState state = CheckpointSessionState::Free;
    u8 active_slot = kInvalidSlotId;
    u8 staging_slot = kInvalidSlotId;
    u8 reserved[2] = {};
    u32 commit_count = 0u;
    u64 committed_bytes = 0u;
    u32 committed_header_crc32 = 0u;
    u32 committed_payload_crc32 = 0u;
    char base_path[kCheckpointPathCap] = {};
};

struct CheckpointSessionEntry
{
    u32 generation = 0u;
    u32 pid = 0u;
    CheckpointSessionState state = CheckpointSessionState::Free;
    u8 active_slot = kInvalidSlotId;
    u8 staging_slot = kInvalidSlotId;
    u8 reserved[2] = {};
    u32 commit_count = 0u;
    u64 committed_bytes = 0u;
    u32 committed_header_crc32 = 0u;
    u32 committed_payload_crc32 = 0u;
    u32 staged_pid = 0u;
    /// Count of operations touching this entry's backing files outside the
    /// registry lock (stage write/unlink, commit/abort/remove unlink). The
    /// entry never becomes `Free` (and `base_path` never becomes reusable)
    /// while this is non-zero. Guarded by the registry lock.
    u32 io_pins = 0u;
    u64 staged_bytes = 0u;
    u32 staged_header_crc32 = 0u;
    u32 staged_payload_crc32 = 0u;
    char base_path[kCheckpointPathCap] = {};
};

struct CheckpointSessionRegistry
{
    CheckpointSessionEntry entries[kMaxCheckpointSessions] = {};
    u32 next_generation = 1u;
    u32 live_count = 0u;
    u64 total_commits = 0u;
    u64 total_restores = 0u;
    u64 total_rollbacks = 0u;
    u64 total_removals = 0u;
#if defined(DUETOS_HOST_TEST)
    u32 host_lock_word = 0u;
#else
    ::duetos::sync::SpinLock lock{};
#endif
};

/// Return the default kernel-wide static BSS checkpoint session registry.
CheckpointSessionRegistry* CheckpointDefaultSessionRegistry();

/// Reset all slots and statistics in `reg`.
void CheckpointRegistryReset(CheckpointSessionRegistry* reg);

/// Format the concrete backing path (`<base_path>.s0` or `.s1`) for `slot_id`.
/// Returns false if arguments are invalid or the path would exceed `out_limit`.
bool CheckpointFormatSlotPath(const char* base_path, u8 slot_id, char* out_path, u32 out_limit);

/// Allocate a bounded session entry for `pid` backed by `base_path`.
/// Rejects null/empty/overlong/duplicate paths and full registries. A path
/// still held by a `Removing` entry counts as a duplicate.
///
/// `max_sessions_for_pid` (0 = no per-PID limit) caps how many non-`Free`
/// entries `pid` may hold; the count and the allocation happen under one
/// registry lock hold, so concurrent creators cannot both pass the check.
/// Exceeding it returns `RegistryFull`.
CheckpointIoStatus CreateSession(CheckpointSessionRegistry* reg, u32 pid, const char* base_path,
                                 CheckpointSessionHandle* out_handle, u32 max_sessions_for_pid = 0u);

/// Snapshot metadata for a live generation-tagged session handle.
CheckpointIoStatus GetSessionInfo(CheckpointSessionRegistry* reg, CheckpointSessionHandle handle,
                                  CheckpointSessionInfo* out_info);

/// Stage `snap` into the session's inactive temp slot (`<base_path>.s0`/`.s1`),
/// stream-writing in bounded chunks via `ops->write_at`, then reading back and
/// validating header + payload CRC32 via `CheckpointValidate`.
///
/// On any I/O or CRC failure, deletes the temp slot and rolls back cleanly
/// without disturbing any previously committed active slot image. Returns
/// `BadState` while a commit/abort unlink of this session is still in flight
/// (the new temp slot could be the file being unlinked).
CheckpointIoStatus StageSession(CheckpointSessionRegistry* reg, CheckpointSessionHandle handle,
                                const CheckpointIoOps* ops, const CheckpointSnapshot& snap, u8* work_buf,
                                usize work_cap, CheckpointStatus* out_codec_status = nullptr);

/// Atomically promote the validated staging slot to `active_slot` and remove
/// the superseded prior slot outside any lock.
CheckpointIoStatus CommitSession(CheckpointSessionRegistry* reg, CheckpointSessionHandle handle,
                                 const CheckpointIoOps* ops);

/// Abort an in-progress stage, removing the temp slot and restoring the prior
/// session state (`Committed` if an active slot exists, else `Created`).
CheckpointIoStatus AbortStage(CheckpointSessionRegistry* reg, CheckpointSessionHandle handle,
                              const CheckpointIoOps* ops);

/// Atomic write-then-commit convenience helper: runs `StageSession` followed
/// by `CommitSession`. Prior committed image remains intact on any failure.
CheckpointIoStatus SaveAndCommit(CheckpointSessionRegistry* reg, CheckpointSessionHandle handle,
                                 const CheckpointIoOps* ops, const CheckpointSnapshot& snap, u8* work_buf,
                                 usize work_cap, CheckpointStatus* out_codec_status = nullptr);

/// Stream the committed active slot into `image_buf`, verify file size and
/// header + payload CRC32 via `CheckpointValidate` before trusting any bytes,
/// decode into `*out_snap` via `CheckpointDecode`, and enforce the consistency
/// gate (`CheckpointVerifyRestoreConsistency` if `expected_for_verify != nullptr`,
/// else `CheckpointValidateSnapshot`).
///
/// NOTE: Decoded raw `out_snap->mem_chunks[i].data` pointers reference slices
/// inside `image_buf`, which must outlive use of `out_snap`.
CheckpointIoStatus RestoreSession(CheckpointSessionRegistry* reg, CheckpointSessionHandle handle,
                                  const CheckpointIoOps* ops, u8* image_buf, usize image_cap,
                                  CheckpointSnapshot* out_snap, const CheckpointSnapshot* expected_for_verify = nullptr,
                                  CheckpointDiff* out_diff = nullptr, CheckpointStatus* out_codec_status = nullptr);

/// Generation-tagged session deletion: validates `handle.generation`, marks the
/// entry `Removing` (the handle is dead from then on), removes backing slot
/// files via `ops->remove` outside any lock, and frees + tombstones the slot
/// once no out-of-lock file operation on it is left. Until then `base_path`
/// stays reserved, so a recreated session can never lose its files to this
/// remove.
CheckpointIoStatus RemoveSession(CheckpointSessionRegistry* reg, CheckpointSessionHandle handle,
                                 const CheckpointIoOps* ops);

/// Human-readable name for a `CheckpointIoStatus` value.
const char* CheckpointIoStatusName(CheckpointIoStatus status);

/// Boot-time and host-test self-test covering both `perf_report` (folded
/// flamegraph, top-K table, heartbeat line) and `checkpoint_io` (atomic
/// write-then-commit, partial I/O rollback, pre-restore CRC32 detection,
/// restore consistency gate, and generation-tagged `RemoveSession`).
///
/// Emits a single-line `SerialWrite("[checkpoint-perf-selftest] PASS (...)\n")`
/// on success, or FAIL + `KBP_PROBE_V(ProbeId::kBootSelftestFail, 0x2106u)`.
void CheckpointPerfCliSelfTest();

} // namespace duetos::proc::checkpoint
