// DuetFS C FFI — hand-written. Mirrors kernel/fs/duetfs/src/ffi.rs.
//
// Bindgen / cbindgen are forbidden — the contract is readable here
// and verified at compile time on the C++ side.
//
// One descriptor (`Device`) covers both memory- and kernel-block-
// handle backends. Construct a Device, hand it to a duetfs_* call,
// drop it. The Rust crate never retains the descriptor or the
// callbacks across calls.
//
// Safety contract for every call:
//   * Input regions are initialized and readable for the full call.
//     Initialized in/out regions (the XTS block buffers) are exclusively
//     writable for the full call. Pure output regions may be uninitialized
//     on entry; DuetFS initializes byte outputs before constructing Rust
//     references and writes structured outputs with raw pointer writes.
//   * Every non-null output region is naturally aligned and disjoint from
//     the descriptor, every input region, and every other output region.
//   * Storage reachable through `Device::cookie` that a callback may read
//     or write is stable and disjoint from the descriptor and every explicit
//     FFI input/output region for the full call. No other thread may mutate
//     input or callback-reachable storage, or access an output/in-out region,
//     until the call returns.
//   * Callbacks obey their prototypes, access callback buffer arguments only
//     for that invocation, and never retain those pointers.
// Native lengths are checked against the operation's documented work cap
// before Rust constructs a slice.
//
// Locking: every call that takes a `Device` holds the global DuetFS
// metadata lock (a sleeping mutex, kernel/fs/duetfs_block_dev.cpp) for the
// whole call, so concurrent calls never interleave inode / block allocation
// or directory updates. Calls may therefore sleep; never make one from IRQ
// context or inside a spinlock / preempt-off section. Nested calls by the
// lock's owner (e.g. from inside a block callback) do not re-lock.
// Lock order: metadata lock -> block-I/O bounce mutex.

#pragma once

#include "util/types.h"

namespace duetos::fs::duetfs
{

static_assert(sizeof(usize) == sizeof(u64), "DuetFS C ABI requires a 64-bit kernel size type");

// ----------------------------------------------------------------
// Constants — kept in lockstep with kernel/fs/duetfs/src/format.rs
// ----------------------------------------------------------------
inline constexpr u32 kKindUnused = 0;
inline constexpr u32 kKindFile = 1;
inline constexpr u32 kKindDir = 2;
inline constexpr u32 kKindSymlink = 3;

inline constexpr u32 kBlockSize = 4096;
inline constexpr u32 kNodeSize = 256;
inline constexpr u32 kRootNodeId = 0;

/// Magic identifying a DuetFS superblock — bytes "DuetFS01"
/// little-endian (byte 0 = 'D' = 0x44, byte 7 = '1' = 0x31).
/// Magic stayed across v1→v9; only the version field bumps.
inline constexpr u64 kMagic = 0x3130534674657544ull;
inline constexpr u32 kVersion = 9; // v9 (DuetOS superblock owner GUID)
inline constexpr u32 kOwnerGuidBytes = 16;
inline constexpr u8 kOwnerGuid[kOwnerGuidBytes] = {
    0x54, 0x45, 0x55, 0x44, 0x53, 0x4F, 0x75, 0x44, 0x45, 0x54, 0x4F, 0x53, 0x44, 0x55, 0x45, 0x54,
};
inline constexpr u32 kXattrNameMax = 255;
inline constexpr u32 kXattrValueMax = 1024;
inline constexpr u32 kPathMax = 4096;
inline constexpr u32 kMaxIoBytes = 1024 * kBlockSize;
/// Largest zero-filled hole duetfs_write_at creates past live EOF (mirrors
/// FFI_MAX_HOLE_FILL_BYTES in src/ffi.rs); a larger one is kStatusHoleTooLarge.
inline constexpr u32 kMaxHoleFillBytes = kMaxIoBytes;
// Largest DuetFS file: the on-disk Node::size_bytes is u32. Bounds
// duetfs_write_at's end offset and duetfs_truncate's size alike (mirrored by
// FFI_MAX_FILE_BYTES in src/ffi.rs). kMaxIoBytes caps the bytes one call
// moves, not the file.
inline constexpr u32 kMaxFileBytes = 0xFFFFFFFFu;
// Legacy single-block CRC-table (<= 4 MiB, crc_table_blocks == 1) layout LBAs
// used by the 256 KiB boot RAM disk and <= 4 MiB self-tests. Larger images
// (up to 128 MiB / 32768 blocks, 2..=32 CRC blocks) derive layout dynamically
// from the validated Superblock in Rust (`DiskLayout::for_total_blocks`).
inline constexpr u32 kJournalLba = 7;
inline constexpr u32 kJournalBlocks = 8;
inline constexpr u32 kSnapshotLba = 15;
inline constexpr u32 kSnapshotBlocks = 7;
inline constexpr u32 kDataLba = 22;
inline constexpr u32 kSaltBytes = 16;
inline constexpr u32 kXtsKeyBytes = 64;
inline constexpr u32 kArgon2MaxPasswordBytes = 1024;
inline constexpr u32 kArgon2MaxSaltBytes = 64;
inline constexpr u32 kArgon2MaxMemoryKiB = 8 * 1024;
inline constexpr u32 kArgon2MaxTimeCost = 10;
inline constexpr u32 kArgon2MaxParallelism = 4;
inline constexpr u32 kLz4MaxInputBytes = 64 * 1024 * 1024;
inline constexpr u32 kEncryptedNo = 0;
inline constexpr u32 kEncryptedAesXts256 = 1;
inline constexpr u32 kMaxInlineExtents = 8;
inline constexpr u32 kIndirectExtentMagic = 0x54584544u; // "DEXT" little-endian
inline constexpr u32 kMaxIndirectExtents = 510;
inline constexpr u32 kMaxTotalExtents = kMaxInlineExtents + kMaxIndirectExtents;
inline constexpr u32 kDirentBlockMagic = 0x52494444u; // "DDIR" little-endian
inline constexpr u32 kDirentSlotsPerBlock = 56;
inline constexpr u32 kDirMaxChildren = kMaxTotalExtents * kDirentSlotsPerBlock;
inline constexpr u32 kSymlinkTargetMax = 1024;
// POSIX permission bits stored per node (owner decision 2026-12-13; mirrors
// NODE_MODE_* in format.rs). A node with no stored mode reports its kind's
// default. Metadata only: authority stays capability-based.
inline constexpr u32 kModePermMask = 07777;
inline constexpr u32 kModeDefaultFile = 0644;
inline constexpr u32 kModeDefaultDir = 0755;
inline constexpr u32 kModeDefaultSymlink = 0777;

// ----------------------------------------------------------------
// Status codes
// ----------------------------------------------------------------
inline constexpr u32 kStatusOk = 0;
inline constexpr u32 kStatusInvalid = 1;
inline constexpr u32 kStatusNotFound = 2;
inline constexpr u32 kStatusNotADir = 3;
inline constexpr u32 kStatusNotAFile = 4;
inline constexpr u32 kStatusNameTooLong = 5;
inline constexpr u32 kStatusNameExists = 6;
inline constexpr u32 kStatusDirNotEmpty = 7;
inline constexpr u32 kStatusNoSpaceData = 8;
inline constexpr u32 kStatusNoSpaceNodes = 9;
inline constexpr u32 kStatusIo = 10;
inline constexpr u32 kStatusReadOnly = 11;
inline constexpr u32 kStatusNoSpaceExtents = 12;
inline constexpr u32 kStatusCorrupt = 13;
inline constexpr u32 kStatusNotASymlink = 14;
inline constexpr u32 kStatusXdevLink = 15;
inline constexpr u32 kStatusSymlinkLoop = 16;
/// duetfs_write_at: the write would zero-fill a hole larger than
/// kMaxHoleFillBytes past the live EOF (Linux maps it to EFBIG). Nothing changed.
inline constexpr u32 kStatusHoleTooLarge = 17;
// duetfs_probe result: could not probe (metadata lock refused inside a
// critical section). Not a verdict on the device. Mirrors PROBE_REFUSED.
inline constexpr u32 kProbeRefused = 2;

// ----------------------------------------------------------------
// Device descriptor
// ----------------------------------------------------------------
/// Most blocks one read_many / write_many call carries (64 KiB). Mirrors
/// MAX_RUN_BLOCKS in block_dev.rs.
inline constexpr u32 kMaxRunBlocks = 16;

extern "C"
{
    using BlockReadFn = i32 (*)(void* cookie, u32 lba, u8* dst);
    using BlockWriteFn = i32 (*)(void* cookie, u32 lba, const u8* src);
    using BlockFlushFn = i32 (*)(void* cookie);
    using BlockReadManyFn = i32 (*)(void* cookie, u32 lba, u32 count, u8* dst);
    using BlockWriteManyFn = i32 (*)(void* cookie, u32 lba, u32 count, const u8* src);
}

struct Device
{
    void* cookie;
    u32 block_count;
    u32 read_only; // 0 = writable, 1 = read-only
    BlockReadFn read;
    BlockWriteFn write;
    BlockFlushFn flush;
    /// Identity of the medium behind `cookie`: (generation << 32) | block
    /// handle, or 0 when there is none (memory images). DuetFS keeps the
    /// validated mount state of a device with an identity between calls, so
    /// two media must never share one, and every write to such a medium must
    /// go through this API or be followed by duetfs_forget_mounts().
    u64 cache_id = 0;
    /// Optional: move `count` (1..=kMaxRunBlocks) consecutive blocks in one
    /// call. Null, or a refusal (non-zero), makes DuetFS move them one by one.
    BlockReadManyFn read_many = nullptr;
    BlockWriteManyFn write_many = nullptr;
};
static_assert(sizeof(Device) == 64);
static_assert(alignof(Device) == 8);

// ----------------------------------------------------------------
// Lookup result
// ----------------------------------------------------------------
struct LookupResult
{
    u32 kind; // kKind* or 0xFFFFFFFF on miss
    u32 node_id;
    u32 size_bytes;
    u32 child_count;
    // Permission bits (0..=kModePermMask): the stored mode, else the kind's
    // default. Returned with the lookup so a stat is one volume open; 0 on
    // a miss.
    u32 mode;
};
static_assert(sizeof(LookupResult) == 20);
static_assert(alignof(LookupResult) == 4);
inline constexpr u32 kKindMiss = 0xFFFFFFFFu;

// ----------------------------------------------------------------
// Directory entry — one child, surfaced by duetfs_readdir.
// `name` is NUL-padded to kNameMax; `name_len` is the valid count.
// ----------------------------------------------------------------
inline constexpr u32 kNameMax = 64;
/// Most entries one duetfs_readdir call returns, whatever `out_max` says.
inline constexpr u32 kReaddirMaxEntries = kBlockSize / 4u;
struct DirEntry
{
    u32 node_id;
    u32 kind; // kKind*
    u32 size_bytes;
    u32 name_len;
    u8 name[kNameMax];
};
static_assert(sizeof(DirEntry) == 80);
static_assert(alignof(DirEntry) == 4);

/// fsck output. `repaired = 1` iff the on-disk bitmap was
/// rewritten. `sb_crc_mismatch = 1` if the superblock's stored
/// CRC didn't match the computed one (informational; CRC failure
/// already causes Fs::open to return kStatusCorrupt before fsck
/// can even run).
struct FsckReport
{
    u32 leaked_blocks;
    u32 missing_blocks;
    u32 orphan_nodes;
    u32 bad_extents;
    u32 repaired;
    u32 sb_crc_mismatch;
    u32 block_crc_mismatch;
    u32 link_count_mismatch;
};
static_assert(sizeof(FsckReport) == 32);
static_assert(alignof(FsckReport) == 4);

// ----------------------------------------------------------------
// FFI surface
// ----------------------------------------------------------------
extern "C"
{
    /// Probe a device for a DuetFS superblock. Returns 1 if valid, 0 if
    /// not DuetFS, kProbeRefused if it could not look (called inside a
    /// critical section, where the metadata lock is refused). Cheap —
    /// only inspects block 0.
    u32 duetfs_probe(const Device* dev);

    /// Format a fresh DuetFS image on the device. Wipes the
    /// superblock + bitmap + node table, then creates the root dir.
    /// Returns kStatusOk or an error code.
    u32 duetfs_mkfs(const Device* dev);

    /// Forget the mount state DuetFS keeps between calls (Device::cache_id),
    /// for every device. Call it after writing another filesystem or a
    /// partition table over a block device: until then lookups on a volume
    /// that was there may still be answered from memory. Costs the next call
    /// one full mount. kStatusInvalid inside a critical section, where the
    /// metadata lock is refused; otherwise kStatusOk. May sleep.
    u32 duetfs_forget_mounts();

    /// Resolve `path` (NUL-terminated, kernel buffer, bounded by
    /// `path_max`) against the FS. POSIX-`lstat`-style — symbolic
    /// links at intermediate components are followed transparently,
    /// but a path landing on a symlink returns the symlink node
    /// (kind == kKindSymlink) so the caller can call `readlink`.
    /// Cyclic / over-deep symlink chains surface as
    /// `kStatusSymlinkLoop`. On miss / corruption / bad args
    /// returns a non-zero status code and `out->kind == kKindMiss`.
    u32 duetfs_lookup(const Device* dev, const u8* path, usize path_max, LookupResult* out);

    /// Like `duetfs_lookup` but follows the final component too
    /// (POSIX-`stat`-style). A path landing on a symlink returns
    /// the resolved target. Returns `kStatusSymlinkLoop` on cyclic
    /// chains, `kStatusNotFound` if the target does not exist.
    u32 duetfs_lookup_follow(const Device* dev, const u8* path, usize path_max, LookupResult* out);

    /// Read up to `dst_max` bytes of `node_id`'s file contents into
    /// `dst` starting at `offset`. On success writes the actual byte
    /// count to `*out_copied` (may be 0 on EOF, < dst_max on partial)
    /// and returns kStatusOk.
    u32 duetfs_read_file(const Device* dev, u32 node_id, u32 offset, void* dst, usize dst_max, usize* out_copied);

    /// Enumerate the children of directory `dir_node_id` starting at
    /// child slot `start_index`, filling up to `out_max` `DirEntry`
    /// records. Writes the produced count to `*out_count` (0 once
    /// `start_index` >= the directory's child_count). Page by
    /// advancing `start_index` by the returned count until it is 0, or
    /// until a page is shorter than asked for (up to kReaddirMaxEntries).
    /// Every call reads and checks the whole directory: ask for large
    /// pages (DirPage in fs/duetfs_dir_page.h).
    /// Returns kStatusNotADir if the node is not a directory.
    u32 duetfs_readdir(const Device* dev, u32 dir_node_id, u32 start_index, DirEntry* out, usize out_max,
                       usize* out_count);

    /// Write `src_max` bytes from `src` to `node_id` starting at
    /// `offset`. Auto-grows the file (realloc + copy) if the write
    /// extends past the current extent. On success writes the byte
    /// count to `*out_written`. `src_max` above kMaxIoBytes or a
    /// write ending past kMaxFileBytes is kStatusInvalid. A write whose offset
    /// is more than kMaxHoleFillBytes past the live EOF is kStatusHoleTooLarge
    /// (no sparse extents: the hole would be real zero blocks), file unchanged.
    ///
    /// Offsets and sizes here are u32 because the on-disk
    /// Node::size_bytes is u32. Callers hold u64 positions: range-check
    /// BEFORE narrowing (EFBIG / EOF), never static_cast a raw u64
    /// (tools/test/test-w2j-duetfs-offset-width-contract.py enforces this).
    // GAP: no DuetFS file exceeds kMaxFileBytes (4 GiB - 1, the u32 on-disk
    // size) — revisit with a node format that stores u64 sizes, and widen
    // the u32 offsets of duetfs_read_file / write_at / truncate with it.
    u32 duetfs_write_at(const Device* dev, u32 node_id, u32 offset, const void* src, usize src_max, usize* out_written);

    /// Like `duetfs_write_at`, but checks `offset <= node.size_bytes` under
    /// the same metadata lock hold as the write and returns `kStatusInvalid`
    /// without modifying the file if `offset` lies past live EOF (no
    /// zero-filled hole and no check-then-write race against truncate).
    u32 duetfs_write_at_no_hole(const Device* dev, u32 node_id, u32 offset, const void* src, usize src_max,
                                usize* out_written);

    /// duetfs_write_at that never extends the file: bytes at or past the
    /// node's live size are not written (`*out_written` reports the short
    /// count, 0 at/after EOF). The size check and the write happen under
    /// one hold of the metadata lock, so a concurrent truncate is never
    /// undone. Page-cache writeback entry (subsystems/linux/
    /// linux_file_mmap.cpp).
    u32 duetfs_write_in_place(const Device* dev, u32 node_id, u32 offset, const void* src, usize src_max,
                              usize* out_written);

    /// Create a file (kind=kKindFile) or directory (kind=kKindDir)
    /// at `path`. The parent must already exist. On success writes
    /// the new node id to `*out_node_id`.
    u32 duetfs_create_path(const Device* dev, const u8* path, usize path_max, u32 kind, u32* out_node_id);

    /// `duetfs_create_path` whose new node carries `mode` (permission bits,
    /// 0..=kModePermMask) from the start; the node is never visible with
    /// another mode. Bits outside kModePermMask are kStatusInvalid.
    u32 duetfs_create_path_mode(const Device* dev, const u8* path, usize path_max, u32 kind, u32 mode,
                                u32* out_node_id);

    /// Permission bits (0..=kModePermMask) of `node_id` into `*out_mode`: the
    /// stored mode, or kModeDefault* for the node's kind when none was ever
    /// stored (every pre-2026-12-13 node). kStatusNotFound for an unused
    /// node. `out_mode` must be non-null.
    u32 duetfs_node_mode(const Device* dev, u32 node_id, u32* out_mode);

    /// chmod by node id: store `mode` (0..=kModePermMask) on a file or
    /// directory in one journaled node write; the kind never changes.
    /// kStatusReadOnly on a read-only device, kStatusNotFound for an unused
    /// node, kStatusInvalid for a symlink or bits outside kModePermMask.
    u32 duetfs_set_mode(const Device* dev, u32 node_id, u32 mode);

    /// chmod by path: resolve `path` following every symlink, then store
    /// `mode` as duetfs_set_mode does. One call under the metadata lock, so
    /// the name cannot move to another node between resolve and store.
    u32 duetfs_set_mode_path(const Device* dev, const u8* path, usize path_max, u32 mode);

    /// Masked chmod by path: resolve `path` and store
    /// `(mode & ~clear_bits) | set_bits` as one read-modify-write under the
    /// metadata lock. Only the permission bits 0777 may be named;
    /// setuid/setgid/sticky bits or a bit in both masks are kStatusInvalid.
    /// `path` must be symlink-free (the caller expands symlinks inside its
    /// own root first): any symlink component, intermediate or final, is
    /// kStatusSymlinkLoop and nothing is stored.
    u32 duetfs_update_mode_path(const Device* dev, const u8* path, usize path_max, u32 clear_bits, u32 set_bits);

    /// Remove `path`. Refuses to remove a non-empty directory
    /// (kStatusDirNotEmpty) or a missing path (kStatusNotFound).
    u32 duetfs_unlink_path(const Device* dev, const u8* path, usize path_max);

    /// Hard-link count of `node_id` into `*out_link_count` (0 for an unused
    /// node). `out_link_count` must be non-null.
    u32 duetfs_node_link_count(const Device* dev, u32 node_id, u32* out_link_count);

    /// Live logical size in bytes of `node_id` into `*out_size_bytes`
    /// (`kStatusNotFound` for an unused node). `out_size_bytes` must be non-null.
    u32 duetfs_node_size(const Device* dev, u32 node_id, u32* out_size_bytes);

    /// Set a file's logical size to `new_size`, growing or shrinking
    /// the underlying extents as needed. Grow allocates zeroed blocks;
    /// shrink frees full tail blocks and zeroes the retained partial
    /// tail. `new_size` is u32, so always within kMaxFileBytes (the
    /// ceiling duetfs_write_at's end offset shares).
    u32 duetfs_truncate(const Device* dev, u32 node_id, u32 new_size);

    /// Walk the metadata, recompute the should-be bitmap, verify
    /// per-block CRCs, and optionally repair (rewrite the on-disk
    /// bitmap + CRC table + SB).
    u32 duetfs_fsck(const Device* dev, u32 repair, FsckReport* out);

    /// Create a symbolic link at `path` pointing at `target`.
    /// `target` is stored verbatim in the symlink node's first
    /// extent (capped at kSymlinkTargetMax bytes). Resolution
    /// through the symlink lives in lookup_path's caller — v3
    /// stops at the symlink and hands its kind back; the caller
    /// re-resolves with the target.
    u32 duetfs_create_symlink(const Device* dev, const u8* path, usize path_max, const u8* target, usize target_max,
                              u32* out_node_id);

    /// Read a symlink's target into `dst`. Same shape as
    /// duetfs_read_file but errors with kStatusNotASymlink if the
    /// node isn't a symlink.
    u32 duetfs_readlink(const Device* dev, u32 node_id, void* dst, usize dst_max, usize* out_copied);

    /// Create a hard link at `new_path` to the inode at `existing_path`.
    /// Stores an independent dirent name in the target directory without
    /// mutating the inode's `name` field.
    u32 duetfs_link(const Device* dev, const u8* existing_path, usize existing_max, const u8* new_path, usize new_max);

    /// Rename / move `old_path` to `new_path` (same-dir or cross-dir).
    /// Updates only the moved dirent without mutating sibling hard links'
    /// names; follows POSIX replacement rules when `new_path` exists.
    u32 duetfs_rename(const Device* dev, const u8* old_path, usize old_max, const u8* new_path, usize new_max);

    /// Linux RENAME_NOREPLACE: as duetfs_rename, but an existing
    /// `new_path` (even `old_path` itself) fails with kStatusNameExists and
    /// nothing changes. The check and the move are one call under the
    /// DuetFS metadata lock, so the target cannot appear in between.
    u32 duetfs_rename_noreplace(const Device* dev, const u8* old_path, usize old_max, const u8* new_path,
                                usize new_max);

    /// Read a raw 4096-byte block at `lba` from the device. Bypasses
    /// the FS layer — used by the journal self-test to verify
    /// post-replay block contents. `dst` must point at a buffer of
    /// at least kBlockSize bytes.
    u32 duetfs_block_read(const Device* dev, u32 lba, u8* dst);

    /// Apply a single (target_lba, payload) write atomically through
    /// the journal. `payload` is a kernel-space pointer to a
    /// kBlockSize-byte buffer. On success the target LBA holds the
    /// new bytes and the journal is empty; on failure the FS is left
    /// in its pre-call state (or, after the next mount's replay,
    /// brought there).
    u32 duetfs_journal_apply(const Device* dev, u32 target_lba, const u8* payload);

    /// Test-only: stage + commit a single (target_lba, payload)
    /// through the journal AND skip the apply step. Used by the
    /// self-test to simulate a torn write between the commit fsync
    /// and the apply-to-target step. The next call that re-opens
    /// the FS (any Fs::open path) replays the txn.
    u32 duetfs_journal_inject_for_test(const Device* dev, u32 target_lba, const u8* payload);

    /// Read the journal descriptor's `state` field. 0 = empty
    /// (clean), 1 = committed (replay pending), 0xFFFFFFFFu = read
    /// error. Diagnostic — Fs::open replays before returning, so a
    /// well-formed mount always reports 0.
    u32 duetfs_journal_state(const Device* dev);

    /// Argon2id KDF. Derives a 64-byte key (kXtsKeyBytes) into
    /// `out_key` from `password` + `salt` and the (m, t, p) costs.
    /// kStatusInvalid for null pointers / empty inputs / overlapping
    /// input-output storage, or params above the kArgon2Max* resource
    /// ceilings. Default v6 params: m=4096 KiB, t=3, p=1.
    u32 duetfs_kdf_argon2id(const u8* password, usize password_len, const u8* salt, usize salt_len, u32 m_cost_kib,
                            u32 t_cost, u32 p_cost, u8* out_key);

    /// Encrypt `buf` (kBlockSize bytes) in place using AES-256-XTS.
    /// `key` is 64 bytes (data || tweak). `sector` is the FS LBA
    /// — the XTS tweak is derived from it.
    u32 duetfs_xts_encrypt_block(const u8* key, u64 sector, u8* buf);

    /// Decrypt `buf` (kBlockSize bytes) in place. Inverse of
    /// duetfs_xts_encrypt_block.
    u32 duetfs_xts_decrypt_block(const u8* key, u64 sector, u8* buf);

    /// Format `dev` as an encrypted DuetFS volume. The caller MUST
    /// already wrap the underlying storage with AES-XTS in/out
    /// callbacks — mkfs writes every metadata block via the wrapper.
    /// `salt` (kSaltBytes) and the (m, t, p) cost params get
    /// persisted in the SB; the SB itself stays plaintext so a
    /// future mounter can read these fields before having the key.
    u32 duetfs_mkfs_encrypted(const Device* dev, const u8* salt, usize salt_len, u32 m_cost_kib, u32 t_cost,
                              u32 p_cost);

    /// Read the SB's encryption metadata without mounting. `dev` is
    /// the RAW (unwrapped) device. Returns kStatusOk + fills the
    /// outs on a recognised v6 SB; kStatusInvalid otherwise. Used
    /// by the C++ side to learn salt + cost params before deriving
    /// the key. `salt_buf_len` MUST be >= kSaltBytes.
    u32 duetfs_read_encryption_meta(const Device* dev, u32* out_encrypted, u32* out_m_cost, u32* out_t_cost,
                                    u32* out_p_cost, u8* out_salt, usize salt_buf_len);

    /// LZ4 compress non-empty `src_len` bytes from `src` into `dst`.
    /// `src_len` is capped at kLz4MaxInputBytes and the source,
    /// destination, and optional out-length storage must not overlap.
    /// Output is
    /// a size-prefixed LZ4 frame (u32-le uncompressed length header +
    /// LZ4 bytes). Caller sizes `dst_max` via `duetfs_lz4_compress_bound`.
    u32 duetfs_lz4_compress(const u8* src, usize src_len, u8* dst, usize dst_max, usize* out_len);

    /// LZ4 decompress a size-prefixed frame from `src` into `dst`.
    /// `dst_max` MUST be >= the original uncompressed length. The
    /// untrusted size prefix is checked against kLz4MaxInputBytes and
    /// `dst_max` before decompression; this call never allocates.
    u32 duetfs_lz4_decompress(const u8* src, usize src_len, u8* dst, usize dst_max, usize* out_len);

    /// Worst-case output size for duetfs_lz4_compress on an input of
    /// `n` bytes (includes the 4-byte size prefix). Cheap (no I/O).
    usize duetfs_lz4_compress_bound(usize n);

    /// Take a snapshot of the live FS metadata. Pins every block
    /// the live allocator currently considers in-use; allocations
    /// after this call skip pinned blocks. `ts_ns` is opaque —
    /// stored in the SB for diagnostic display ("snapshot taken
    /// N seconds ago"). Returns kStatusOk or an error code.
    u32 duetfs_snapshot_create(const Device* dev, u64 ts_ns);

    /// Restore the snapshot slot on top of the live metadata. The
    /// FS returns to exactly the state captured by the most recent
    /// duetfs_snapshot_create. Idempotent.
    u32 duetfs_snapshot_restore(const Device* dev);

    /// Snapshot presence. 0 = absent, 1 = present, 2 = restore in progress,
    /// 0xFFFFFFFFu = read error / corrupt SB.
    u32 duetfs_snapshot_present(const Device* dev);

    /// Set / replace `name`'s value on the node at `path` using copy-on-write
    /// and a single journal transaction committing node + bitmap + CRC table.
    /// `name_len` <= kXattrNameMax (255); `value_len` <= kXattrValueMax (1024).
    /// Use a name like "system.posix_acl_access" for an ACL.
    u32 duetfs_xattr_set(const Device* dev, const u8* path, usize path_max, const u8* name, usize name_len,
                         const u8* value, usize value_len);

    /// Read `name`'s value on the node at `path` into `dst`. Writes
    /// the full value length to `*out_len` (may exceed `dst_max` —
    /// caller probes for size by passing a 0-byte dst).
    u32 duetfs_xattr_get(const Device* dev, const u8* path, usize path_max, const u8* name, usize name_len, u8* dst,
                         usize dst_max, usize* out_len);

    /// List xattr names on the node at `path` as a NUL-separated
    /// stream in `dst`. Writes the bytes-needed to `*out_len`.
    u32 duetfs_xattr_list(const Device* dev, const u8* path, usize path_max, u8* dst, usize dst_max, usize* out_len);

    /// Remove `name`'s entry on the node at `path`. Returns
    /// kStatusNotFound if no such xattr exists; frees the xattr
    /// block if the last entry is removed.
    u32 duetfs_xattr_remove(const Device* dev, const u8* path, usize path_max, const u8* name, usize name_len);
}

} // namespace duetos::fs::duetfs
