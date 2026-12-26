#pragma once

#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS FAT32 driver — v0 (read-only BPB parse + root-dir walk).
 *
 * Scope:
 *   - Recognise a FAT32 volume by reading LBA 0 of a block-device
 *     handle, validating the BPB (bytes_per_sector, sectors_per_cluster,
 *     reserved + FAT counts, "FAT32" in fs_type, 0x55AA at 510/511).
 *   - Enumerate the root directory (cluster chain starting at
 *     BPB.root_cluster). v0 follows the chain through the FAT, so a
 *     multi-cluster root works even without LFN decoding. Only short
 *     8.3 names are reported; LFN (attr == 0x0F) entries are skipped.
 *   - Log one line per non-deleted, non-volume-label entry:
 *     name, attrs, first cluster, size.
 *
 * Capabilities beyond the original v0 parse:
 *   - File content read by cluster-chain walk (Fat32ReadFile).
 *   - Long filename (LFN / VFAT) decoding AND emission.
 *   - Subdirectory recursion and path-based operations.
 *   - Writes: create, append, truncate, delete, mkdir, rmdir.
 *   - Streaming append to zero-size files (create-empty + append).
 *
 * Context: kernel. Safe in task context (issues BlockDeviceRead,
 * which is polling-mode synchronous).
 */

namespace duetos::fs::fat32
{

/// Max volumes we track. One per partition-block handle is plenty —
/// the block layer caps at 16, so 16 here matches.
inline constexpr u32 kMaxVolumes = 16;

/// DuetOS-ownership markers stamped into the FAT32 BPB by every
/// volume DuetOS itself formats. The BS_VolID serial (offset 67) is
/// set to `kDuetOsVolumeId` and the 11-byte volume label (offset 71)
/// begins with `kDuetOsVolumeLabel`. Both `Fat32Format` (the on-target
/// formatter) and `tools/qemu/make-gpt-image.py` (the CI/dev scratch
/// image builder) stamp these, so the boot FAT volume in QEMU and any
/// installer-laid volume carry them; a foreign volume (a Windows EFI
/// System Partition, a real Linux FAT, a random USB stick) does not.
///
/// This is the single source of truth for "is this FAT volume one
/// DuetOS owns?" — `Fat32Probe` adopts only volumes that match BOTH
/// markers as writable system volumes (see `Fat32VolumeIsDuetOsOwned`).
/// Requiring both makes an accidental match on a foreign disk
/// vanishingly unlikely. (Not a security boundary: a disk that
/// deliberately forges both markers can still get adopted — the
/// threat model here is accidental corruption of the user's own
/// Windows/Linux install, not a hostile disk.)
inline constexpr u32 kDuetOsVolumeId = 0xCAFEBABE;
inline constexpr char kDuetOsVolumeLabel[] = "DUETOS";

/// Max directory entries we carry in a per-volume snapshot. Enough
/// for a handful of test files; real filesystems should enumerate
/// on demand (follow-up slice).
inline constexpr u32 kMaxDirEntries = 32;

/// A single parsed directory entry. `name` carries either the
/// LFN-decoded long name (when a valid LFN sequence preceded the
/// SFN in the directory) or the 8.3 short name. UTF-16 codepoints
/// outside ASCII are replaced with '?' in v0 — no UTF-8 yet.
struct DirEntry
{
    char name[128];    // either long name or 8.3, NUL-terminated
    u8 attributes;     // FAT attribute byte (0x20 = ARCHIVE, 0x10 = DIR, etc.)
    u32 first_cluster; // 0 for entries with no cluster (zero-length file)
    u32 size_bytes;    // size field; 0 for directories
    u16 mtime_date;    // FAT write-date word (bytes 24-25): bits 15-9=year-1980, 8-5=month, 4-0=day
    u16 mtime_time;    // FAT write-time word (bytes 22-23): bits 15-11=hour, 10-5=min, 4-0=sec/2
    // Directory-slot identity of the entry (in-memory only, never on disk).
    // `slot_pos` = absolute byte position of the entry's SFN record inside
    // the partition (sector LBA * bytes_per_sector + offset in sector); never
    // 0 for a decoded entry because LBA 0 is the boot sector. 0 for the
    // synthesized root entry. `slot_gen` = the volume's in-memory generation
    // of that slot when the entry was decoded: every slot allocation and
    // slot free (create / delete / rename / rmdir) moves it to a fresh,
    // never-reused value (see Fat32SlotGeneration); truncate does not (the
    // file keeps its slot and identity, only its chain changes).
    // Together they identify one file incarnation for the page cache and
    // fd / handle identity; first_cluster does not (a freed chain is reused
    // by other files, an empty file has none).
    u64 slot_pos;
    u64 slot_gen;
    // Monotonic mount incarnation of the Volume this entry was resolved from
    // (0 for unbound / stack-allocated test volumes). Validated under
    // Fat32VolumeGuard so a recycled registry slot cannot redirect an in-flight
    // read/write onto replacement media.
    u64 mount_incarnation;
};

struct Volume
{
    u32 block_handle;
    u32 block_generation;  // BlockDeviceGeneration(block_handle) when mounted (0 = unbound test volume)
    u64 mount_incarnation; // Monotonic non-zero incarnation for mounted registry slots (0 = unbound/empty)
    u32 bytes_per_sector;
    u32 sectors_per_cluster;
    u32 reserved_sectors;
    u32 num_fats;
    u32 fat_size_sectors;
    u32 total_sectors;
    u32 root_cluster;
    u32 data_start_sector;  // LBA (within the partition) of cluster 2
    u32 volume_id;          // BS_VolID serial (BPB offset 67)
    char volume_label[12];  // BS_VolLab (BPB offset 71, 11 bytes), NUL-terminated
    bool read_only;         // writes refused: a read-only mount, or a writable one that was stopped later
    bool mounted_read_only; // read_only as it was at mount time (device write-protected, or a foreign mount)
    u32 root_entry_count;   // filled count of root_entries below
    DirEntry root_entries[kMaxDirEntries];
};

/// True iff `v` carries BOTH DuetOS-ownership markers (BPB serial ==
/// kDuetOsVolumeId and label begins with kDuetOsVolumeLabel). Used by
/// `Fat32Probe` to decide whether to adopt the volume as a writable
/// system volume. A foreign FAT volume returns false and is never
/// registered at boot, so `Fat32Volume(0)` (which ~all kernel/userland
/// persistence treats as "the system data volume") can never resolve to
/// a partition DuetOS does not own. Safe to call with v == nullptr
/// (returns false).
bool Fat32VolumeIsDuetOsOwned(const Volume* v);

/// Out-of-band ownership registry (triage-B S14). The on-disk markers above
/// are forgeable by any disk that copies them, so they are only the first
/// factor. With enforcement ON a volume is "DuetOS owned" only if its block
/// device is ALSO registered here: a record the kernel keeps in RAM, never
/// read from the media. An entry is keyed by (block handle, device
/// generation), so a handle reused by a different device after an unplug does
/// not inherit it. Stored in a collision-free 64-entry table (matching
/// `kBlockMaxDevices`).
///
/// In the kernel, `Fat32ProbeAllBlockDevices` wires
/// `drivers::storage::BlockDeviceGeneration`, seeds eligible fixed non-USB
/// boot-present DuetOS volumes on the initial boot pass, and enables
/// enforcement permanently (`Fat32Format` also registers freshly formatted
/// handles). Under `DUETOS_HOST_TEST` enforcement starts OFF so standalone
/// unit tests can toggle it explicitly. Adds are refused for a dead device
/// (generation 0). Callable from any context.
///
/// Source of a device's current generation (0 = not live); the caller wires
/// `drivers::storage::BlockDeviceGeneration`. Until set, Add fails and
/// Contains is false (fail closed): the registry itself never touches the block
/// layer.
using Fat32GenerationFn = u32 (*)(u32 block_handle);
void Fat32OwnedRegistrySetGenerationSource(Fat32GenerationFn fn);
void Fat32OwnedRegistrySetEnforced(bool on);
bool Fat32OwnedRegistryEnforced();
/// Register the CURRENT incarnation of `block_handle`. False if the device is
/// not live.
bool Fat32OwnedRegistryAdd(u32 block_handle);
void Fat32OwnedRegistryRemove(u32 block_handle);
/// True iff `block_handle` is registered at its current device generation.
bool Fat32OwnedRegistryContains(u32 block_handle);

/// True iff `v` is null or was mounted strictly read-only (e.g. via
/// `Fat32MountForeignReadOnly`). Every mutating FAT32 entry point
/// refuses volumes where this is true.
bool Fat32VolumeIsReadOnly(const Volume* v);

/// Guarded read of `mounted_read_only` (false if null or not live). Unlike
/// Fat32VolumeIsReadOnly it stays false for a writable volume stopped later.
bool Fat32VolumeMountedReadOnly(const Volume* v);

/// Probe a block-device handle for a DuetOS-owned FAT32 volume. On
/// success: validates BPB geometry (`ValidateGeometry`), verifies
/// `Fat32VolumeIsDuetOsOwned`, fills the volume registry, registers
/// the partition with `BlockOwnedRegionAdd`, logs one summary line +
/// one line per root-dir entry, and writes `*out_index` with the new
/// volume slot. On any failure (bad BPB, unsupported geometry, foreign
/// volume, I/O error) returns false and logs a diagnostic.
bool Fat32Probe(u32 block_handle, u32* out_index);

/// Generation-checked sibling of `Fat32Probe`: requires `block_handle` to be
/// live at `expected_generation` (non-zero) across the probe and adoption.
/// Never evicts a live replacement mount when `expected_generation` is 0 or
/// mismatches the live generation. Optionally returns the adopted volume's
/// strictly monotonic `mount_incarnation` via `out_mount_incarnation`.
bool Fat32ProbeForGeneration(u32 block_handle, u32 expected_generation, u32* out_index,
                             u64* out_mount_incarnation = nullptr);

/// Guarded read of `v`'s current `mount_incarnation` (0 if null or not live).
u64 Fat32VolumeMountIncarnation(const Volume* v);

/// Guarded identity check: true iff `v` is live and matches the exact
/// `(expected_block_handle, expected_block_gen, expected_incarnation)` tuple.
bool Fat32VolumeMatchesIdentity(const Volume* v, u32 expected_block_handle, u32 expected_block_gen,
                                u64 expected_incarnation);

/// Guarded entry-to-volume mount check: true iff `v` is live and `e` belongs
/// to `v`'s current mount incarnation (rejects zero incarnation on mounted
/// registry volumes even for slotless root entries).
bool Fat32EntryMatchesLiveVolume(const Volume* v, const DirEntry& e);

/// Recursive RAII guard pinning volume `v` under its per-volume mutex and
/// verifying that `v` is live and still matches `(expected_block_handle,
/// expected_block_gen, expected_incarnation)`. While held, neither
/// Fat32ForgetVolume nor Fat32Probe can evict or reuse `v`'s registry slot.
class Fat32PinnedVolumeGuard
{
  public:
    Fat32PinnedVolumeGuard(const Volume* v, u32 expected_block_handle, u32 expected_block_gen,
                           u64 expected_incarnation);
    ~Fat32PinnedVolumeGuard();
    bool Valid() const { return m_valid; }
    Fat32PinnedVolumeGuard(const Fat32PinnedVolumeGuard&) = delete;
    Fat32PinnedVolumeGuard& operator=(const Fat32PinnedVolumeGuard&) = delete;

  private:
    u32 m_slot;
    bool m_owns;
    bool m_valid;
};

/// Arm the one-shot boot owned-volume seed pass in `Fat32ProbeAllBlockDevices`.
/// Must be called ONLY from `BootBringupDevices` (under
/// `SystemVolumeStoragePassScope`) once boot-attached storage controllers
/// (NVMe/AHCI/virtio-blk + GPT) have registered their devices. Premature
/// `Fat32ProbeAllBlockDevices` / `Fat32ProbeNewBlockDevices` calls before this
/// point (e.g. deferred `elfexec`/`peexec` polling) return without adopting
/// unvetted devices or prematurely locking an empty owned-volume registry.
void Fat32AllowBootOwnedSeed();

/// Walk every currently registered block device (including GPT partition
/// handles created by `gpt::GptProbeAllBlockDevices`) and call `Fat32Probe`
/// on each. Safe and idempotent for already-mounted DuetOS volumes; runs
/// unconditionally at boot (including Release builds).
void Fat32ProbeAllBlockDevices();

/// Probe-all restricted to block devices no probe-all pass has visited at
/// their current device generation (registered or replaced since), RAM
/// disks excluded (never system-volume candidates), then one full
/// system-volume selection pass if anything changed. Cheap when nothing is
/// new, so boot may call it repeatedly. Task context.
void Fat32ProbeNewBlockDevices();

/// Explicit, opt-in, strictly READ-ONLY mount for a foreign FAT32
/// volume (e.g. Windows ESP, Linux FAT, removable USB media) for
/// interop reading. Deliberately bypasses the DuetOS ownership-marker
/// gate while preserving full geometry validation (`ValidateGeometry`):
///   - Always registers at a volume slot >= 1 (NEVER slot 0, even when
///     slot 0 is empty), so `Fat32Volume(0)` can never resolve to a
///     foreign partition.
///   - Marks `Volume::read_only = true` so every FAT32 write/create/
///     delete/truncate/mkdir/rmdir/rename/trim entry point refuses it.
///   - Never calls `BlockOwnedRegionAdd`, keeping the block-layer
///     owned-write chokepoint closed on the foreign partition.
/// A volume that is already mounted read-only is adopted, not mounted twice.
/// Returns true and writes `*out_index` (>= 1) and, if given, the volume's
/// `mount_incarnation` to `*out_incarnation` on success. Every success is one
/// claim on the volume: undo it with `Fat32ReleaseForeignVolume`.
bool Fat32MountForeignReadOnly(u32 block_handle, u32* out_index, u64* out_incarnation = nullptr);

u32 Fat32VolumeCount();
const Volume* Fat32Volume(u32 index);

/// The volume that holds the DuetOS system files (GUARD.DAT, TPMBASE.DAT;
/// see fs/system_reserved.h): where security/guard.cpp and
/// drivers/tpm/tpm_baseline_boot.cpp persist. Chosen by fs/system_volume.cpp
/// from the install records (SYSVOL.DAT: the volume whose GPT partition GUID
/// matches the one recorded at install), never by probe order,
/// removable/fixed or the public ownership marker. nullptr before
/// selection, while no unique match exists, and for the rest of the boot
/// once a selection was revoked (contradicted by a later volume, the volume
/// forgotten, or its block device replaced behind the same handle). Never
/// moves from one volume to another.
const Volume* Fat32SystemVolume();

/// The ESP of the same install (boot-slot record, grub.cfg, /EFI). Same
/// selection pass and lifetime as Fat32SystemVolume(); may be the same
/// volume (DuetFS system partition or a legacy install). nullptr if none.
const Volume* Fat32EspVolume();

/// Best-effort scope for DIAGNOSTIC / TELEMETRY writers.
///
/// Real filesystem users must block on the volume lock — losing a user's
/// write because the disk was busy is not acceptable. Diagnostic writers
/// are the opposite: a boot-slot state file or a kpath TSV is worth
/// nothing if producing it can wedge the caller.
///
/// That distinction is not academic. On 2026-08-03 a FAT32 write wedged
/// while holding the volume lock; the kheartbeat task then blocked
/// acquiring it inside PersistBootSlotState and never beat again for 455
/// seconds. HungTaskTick() then ran from inside the heartbeat beat (it has
/// its own task now), so the detector went with it - a task hung for 459 s
/// produced zero warnings and the whole thing surfaced only as an opaque
/// `qemu_timeout`. A watchdog that the watched subsystem can block is not
/// a watchdog.
///
/// Acquire volume 0's lock up front with a bound. On success every nested
/// Fat32 call on that volume inside the scope takes the existing recursive-
/// entry path (Fat32VolumeGuard sees `owner == me`) and does not re-lock, so
/// the whole sequence is covered by this one bounded acquire. On failure the
/// caller MUST skip its write — it must not fall through and call Fat32
/// entries, which would block exactly as before.
///
/// Returns true iff the lock was acquired; pair with Fat32EndBestEffort.
[[nodiscard]] bool Fat32BeginBestEffort(u64 timeout_ticks);
void Fat32EndBestEffort();

/// Volume-scoped best-effort lock. Identical contract to
/// `Fat32BeginBestEffort`, but acquires ONLY `v`'s per-volume mutex so I/O
/// contention on another volume cannot block this caller. Pair with
/// `Fat32EndBestEffortForVolume(v)`.
[[nodiscard]] bool Fat32BeginBestEffortForVolume(const Volume* v, u64 timeout_ticks);
void Fat32EndBestEffortForVolume(const Volume* v);

/// Outcome of a watchdog-safe bounded acquisition of the selected ESP volume.
enum class Fat32TryStatus : u8
{
    Ok = 0,   // Live writable ESP acquired; caller holds its per-volume mutex (release via Fat32EndBestEffortForVolume)
    None = 1, // No live ESP selected (no lock held)
    ReadOnly = 2, // Selected ESP is read-only (no lock held)
    Busy = 3,     // Selected ESP's per-volume mutex timed out (no lock held; retry next beat)
};

/// Bounded, watchdog-safe ESP resolution + lock acquisition. Reads the
/// seqlock selection snapshot without blocking, acquires ONLY the actual
/// selected ESP slot's per-volume mutex with `timeout_ticks`, and revalidates
/// its registry slot, block handle, generation, and writability while held.
/// On `Fat32TryStatus::Ok`, `*out_vol` is non-null and the caller MUST pair
/// with `Fat32EndBestEffortForVolume(*out_vol)`. On any other status `*out_vol`
/// is nullptr and no lock is held.
[[nodiscard]] Fat32TryStatus Fat32TryAcquireEspVolume(u64 timeout_ticks, const Volume** out_vol);

/// Ticks a diagnostic writer should wait before giving up. Long enough to
/// ride out ordinary contention, far short of any harness timeout.
inline constexpr u64 kFat32BestEffortTicks = 50; // 0.5 s at 100 Hz

/// Case-insensitive lookup for an 8.3 name in the volume's root
/// snapshot. `name` is the human-form "HELLO.TXT" (as emitted by
/// Fat32Probe into DirEntry.name), NOT the raw 11-byte spaced
/// form. Returns nullptr on miss. Prefer `Fat32FindInRootCopy` so callers
/// never hold a raw pointer into mutable `v->root_entries[]` after guard exit.
const DirEntry* Fat32FindInRoot(const Volume* v, const char* name);

/// Guarded copy-out sibling of `Fat32FindInRoot`: copies the matched entry
/// into caller-owned `*out` (stamping `out->mount_incarnation`) while holding
/// `Fat32VolumeGuard`. Returns false on miss or if `v` is no longer live.
bool Fat32FindInRootCopy(const Volume* v, const char* name, DirEntry* out);

/// Multi-component path lookup. `path` is interpreted relative
/// to the volume root; a leading '/' is tolerated. Components are
/// separated by '/', each matched case-insensitively against the
/// 8.3 name. Empty / "/" yields a synthesised "root" DirEntry.
///
/// On success fills `*out` and returns true. `out` is caller-
/// owned storage, not a pointer into the volume; this path walks
/// beyond the cached root snapshot, so no stable pointer exists.
///
/// Out scope (this slice): LFN decoding; symlinks. A miss on any
/// component short-circuits and returns false.
bool Fat32LookupPath(const Volume* v, const char* path, DirEntry* out);

/// Case-insensitive lookup of one name (long or 8.3) in the directory whose
/// chain starts at `dir_cluster`. Walks the whole directory (up to the FAT
/// 2 MiB limit), not a fixed-size listing. False when the name is absent
/// OR the walk failed (I/O error, corrupt / cyclic chain). Takes the volume
/// lock.
bool Fat32FindInDirByCluster(const Volume* v, u32 dir_cluster, const char* name, DirEntry* out);

/// Enumerate a directory's entries into `out[0..cap-1]`, starting
/// at `first_cluster`. Returns the number of filled entries. LFN
/// fragments, deleted slots, volume-label entries, and the "."
/// / ".." synthetic entries are skipped. A walk failure (I/O error, chain
/// past the FAT 2 MiB directory limit) returns the entries read so far; use
/// Fat32ListDirByClusterChecked to detect it.
u32 Fat32ListDirByCluster(const Volume* v, u32 first_cluster, DirEntry* out, u32 cap);

/// Fat32ListDirByCluster with an error channel: true iff the walk reached the
/// end of the directory or filled `cap` entries; false on bad arguments, an
/// I/O error, an unreadable FAT link or a chain longer than 2 MiB (corrupt /
/// cyclic). `*out_count` is always written (possibly partial on false).
bool Fat32ListDirByClusterChecked(const Volume* v, u32 first_cluster, DirEntry* out, u32 cap, u32* out_count);

/// Windowed directory listing: up to `cap` entries starting at raw record
/// ordinal `start_slot` (0 = the first record) of the directory whose chain
/// starts at `first_cluster`. Returns the entry count (0..cap), or -1 on bad
/// arguments, an I/O error, an invalid FAT link or a chain past the 2 MiB
/// directory limit. `*out_next_slot` is the resume ordinal for the next call
/// (always just past an SFN record, so an LFN run is never split); `*out_end`
/// is true once the end of the directory was reached. FAT never compacts a
/// directory, so the ordinal stays valid while entries are created or deleted
/// between calls (such entries may or may not appear, as POSIX readdir
/// permits). Takes the volume lock.
i64 Fat32ListDirWindow(const Volume* v, u32 first_cluster, u64 start_slot, DirEntry* out, u32 cap, u64* out_next_slot,
                       bool* out_end);

/// Fat32ListDirWindow for a directory a caller opened earlier, re-proven
/// under the SAME volume-lock hold as the walk, so no rmdir + cluster reuse
/// can land between the check and the read. `dir_slot_pos != 0`: the
/// incarnation (`dir_slot_pos`, `dir_gen`) must still resolve to a directory
/// whose chain starts at `first_cluster`. `dir_slot_pos == 0` (the
/// synthesized root entry has no slot): `dir_gen` must equal the volume's
/// `mount_incarnation` (falling back to `block_handle` only for synthetic
/// unbound test volumes with `mount_incarnation == 0`), so a reused volume
/// index and block handle is refused.
/// Returns -1 when the identity no longer holds, as well as on every
/// Fat32ListDirWindow failure. Takes the volume lock.
i64 Fat32ListDirWindowAtSlot(const Volume* v, u32 first_cluster, u64 dir_slot_pos, u64 dir_gen, u64 start_slot,
                             DirEntry* out, u32 cap, u64* out_next_slot, bool* out_end);

/// Read up to `max` bytes of a file's contents into `out`. Returns
/// the number of bytes actually written (0..file.size_bytes), or
/// -1 on any I/O failure. Safe to call with max==0 (trivially
/// returns 0). Follows the cluster chain through the FAT; no
/// caching, no prefetch. Clusters that are adjacent on disk are
/// read with one command per 64 KiB.
///
/// Bounded: caps at 65536 clusters (256 MiB at 4 KiB cluster), so
/// a corrupt chain that self-loops can't spin forever. Bounded
/// loop also protects against the compiler-noticed infinite-loop
/// undefined-behaviour warnings clang emits at -O3.
i64 Fat32ReadFile(const Volume* v, const DirEntry* e, void* out, u64 max);

/// Offset-aware read for syscall-driven cursors. Reads up to `len`
/// bytes starting at byte `offset` into `out`. Returns the number
/// of bytes copied (0 at EOF, capped to file size - offset), or
/// -1 on I/O failure. Walks the cluster chain to skip past
/// `offset`, then resumes the standard cluster-by-cluster read
/// path. Used by the Win32 file syscalls' `DoFileRead` to back
/// FAT32-routed handles whose `cursor` advances per call.
i64 Fat32ReadAt(const Volume* v, const DirEntry* e, u64 offset, void* out, u64 len);

/// Callback signature for Fat32ReadFileStream. `data` points into
/// internal scratch — valid only for the duration of the call.
/// Returning false stops the stream cleanly.
using ReadChunkCb = bool (*)(const u8* data, u64 len, void* ctx);

/// Stream a file's contents in order, calling `cb` with chunks of at
/// most 4 KiB, each starting at a 4 KiB boundary of its cluster (one
/// chunk per cluster when clusters are 4 KiB or smaller; the last one
/// is trimmed to the file's size). `cb` may call back into this
/// driver on the same volume. Good for piping to the console or
/// a network socket without needing to allocate a size-of-file
/// buffer. Returns true on clean completion OR when cb stops the
/// walk; false on I/O error.
bool Fat32ReadFileStream(const Volume* v, const DirEntry* e, ReadChunkCb cb, void* ctx);

/// Overwrite `len` bytes at byte offset `offset` inside the file
/// described by `e`. NO size change, NO new cluster allocation —
/// `offset + len` MUST be <= `e->size_bytes`. Returns the number
/// of bytes written (== len on success), or -1 on validation /
/// I/O error.
///
/// Identity: when `e->slot_pos != 0` the file incarnation (`slot_pos`,
/// `slot_gen`) is resolved again under the same volume-guard hold as the
/// write (following renames / orphans like Fat32EntryAtSlot), and its LIVE
/// first cluster and size are used: a snapshot taken earlier can never
/// direct the write into clusters a truncate freed and another file now
/// owns. -1 when the incarnation is gone or the write passes its live size.
/// An entry without a slot identity (`slot_pos == 0`) is trusted as given.
///
/// Implementation:
///   - Walks the cluster chain from `first_cluster` to find the
///     starting cluster for `offset`.
///   - For any cluster whose byte range is fully inside [offset,
///     offset+len), writes the caller's buffer directly (full-
///     cluster transfer, no read-modify-write).
///   - For partial clusters (head / tail), reads the cluster,
///     patches the bytes in place, writes back.
///   - Issues writes through BlockDeviceWrite on the volume's
///     partition handle. The backing driver (AHCI WRITE_DMA_EXT
///     today) must be writable; NvmeBlockWrite has always been.
///
/// Out of scope in this slice: extending a file, creating a new
/// file, allocating free clusters, FAT mirror updates for the
/// allocation-table itself (the only FAT entries we touch are
/// read-only). FSInfo is not updated.
i64 Fat32WriteInPlace(const Volume* v, const DirEntry* e, u64 offset, const void* buf, u64 len);

/// Append `len` bytes to the END of a file that lives in the root
/// directory. Allocates free clusters as needed, chains them to
/// the existing tail, writes the caller's bytes into them, and
/// patches the on-disk directory entry's size field in place.
/// Returns the number of bytes appended (== len on success), or
/// -1 on validation / allocation / I/O failure.
///
/// Mutates BOTH FAT copies to keep the mirror in sync. Does NOT
/// update FSInfo (free_count / next_free are only hints; Linux
/// and Windows rebuild them on mount if stale). Supports
/// appending to a zero-size file: the first append allocates an
/// initial cluster and patches the directory entry's
/// first_cluster field, so the create-empty + append-chunks
/// streaming pattern works end-to-end.
i64 Fat32AppendInRoot(const Volume* v, const char* name, const void* buf, u64 len);

/// Create a new file in the root directory with the given name
/// and initial content. `name` may be a short 8.3 form or a long
/// filename — LFN (VFAT) entries are emitted automatically when
/// the name exceeds 8.3 limits or contains lowercase.
///
/// Behavior:
///   - Finds unused directory slot(s) in the root cluster chain
///     (reserves a run of contiguous slots when LFN is needed).
///   - If bytes != nullptr && len > 0: allocates one or more
///     clusters, writes the content, chains them, and records
///     first_cluster + size in the directory entry.
///   - Writes the SFN record (attributes = 0x20 = ARCHIVE) and
///     any preceding LFN fragment records.
///   - Does NOT support root-cluster-full growth. A filled root
///     dir returns -1.
///
/// Returns the file's new size on success, -1 on failure.
/// Duplicate-name detection: returns -1 if a non-deleted entry
/// with the same 8.3 already exists.
i64 Fat32CreateInRoot(const Volume* v, const char* name, const void* buf, u64 len);

/// Delete a file from the root directory. Finds the entry by
/// name, marks the SFN record's first byte to 0xE5 (FAT's
/// deleted marker), frees the entire cluster chain by writing
/// 0 to each entry in both FAT copies. Refreshes the cached
/// root snapshot.
///
/// Returns true on success, false if the file is not found or
/// I/O fails mid-way. On partial failure the on-disk state MAY
/// be inconsistent — v0 has no journaling.
/// A directory is refused, as in Fat32DeleteAtPath and Fat32DeleteAtPathIf;
/// Fat32RmdirAtPath removes one.
bool Fat32DeleteInRoot(const Volume* v, const char* name);

/// Flush the volume's underlying block device. Routes through
/// BlockDeviceFlush, which translates to an NVMe Flush or
/// AHCI FLUSH CACHE EXT on real hardware so writes since the
/// last flush are guaranteed to be on non-volatile media.
/// Mutating operations order their own writes with internal
/// flushes (see wiki/filesystem/FAT32.md "Crash consistency").
/// Userland fsync() will route here too once it lands.
/// Returns true on a durable flush. A device reporting
/// kBlockFlushUnsupported is treated as success only because no
/// barrier can be issued; its completed writes may still sit in a
/// volatile cache (virtio 1.2 §5.2.6), so durability and crash ordering
/// are not guaranteed. Fat32SyncStatus reports NoBarrier. False on a
/// real flush error (controller wedge) or a null volume.
bool Fat32Sync(const Volume* v);

/// Tri-state flush outcome for callers that report durability.
enum class Fat32SyncResult : u8
{
    Durable,   ///< writes before the call are on non-volatile media
    NoBarrier, ///< device has no flush; writes are issued, durability unknown
    Failed,    ///< flush error or null volume
};

/// Same flush as Fat32Sync, keeping the three outcomes apart.
Fat32SyncResult Fat32SyncStatus(const Volume* v);

/// Issue a batch TRIM/discard across the volume's free clusters.
/// Walks the FAT looking for entry == 0 (free) and hands every
/// contiguous run of free clusters to BlockDeviceDiscard.
/// Useful as the "fstrim" command's backend on backends that
/// support discard (NVMe / AHCI / virtio-blk SSDs). v0 caps the
/// walk at 1 M FAT entries — well above any image we'd run on
/// commodity hardware — to bound the work. Returns the number
/// of clusters hinted, or -1 on I/O error walking the FAT.
i64 Fat32Trim(const Volume* v);

/// Truncate a root-dir file to `new_size` bytes. Three cases:
///   - new_size == current: no-op, returns 0.
///   - new_size >  current: equivalent to Fat32AppendInRoot of
///     (new_size - current) zero bytes.
///   - new_size <  current: walks the chain to the cluster
///     containing byte (new_size - 1), marks it EOC, frees all
///     subsequent clusters. If new_size == 0, also releases
///     first_cluster and zeros that field in the directory
///     entry. Updates size in place.
///
/// Returns the new size on success, -1 on failure.
i64 Fat32TruncateInRoot(const Volume* v, const char* name, u64 new_size);

// ---------------------------------------------------------------
// Path-based CRUD. These walk the path's parent directory, then
// perform the same operation the InRoot versions do but against
// any directory cluster, not just the root. `path` is
// volume-relative (leading '/' tolerated). All fail with -1 /
// false if an intermediate component doesn't exist, isn't a
// directory, or the parent directory is unwritable (v0 rejects
// growth of a full-cluster directory).
// ---------------------------------------------------------------

i64 Fat32CreateAtPath(const Volume* v, const char* path, const void* buf, u64 len);

enum class Fat32CreateStatus : u8
{
    Created,
    Exists,    // the name is taken (by a file or a directory)
    NoParent,  // the parent directory does not resolve
    BadName,   // not a name FAT32 can store
    NoSpace,   // the directory needs a cluster and none is free
    OverQuota, // the caller's disk quota allows no further file
    ReadOnly,
    Refused, // system-reserved path without a SystemFileWriteScope
    Io,
};

/// open(O_CREAT): create the empty file `path` unless the name is taken.
/// The check, the create and the read-back of the entry (`out`, set on
/// Created or Exists) are one Fat32VolumeGuard hold, so of two racing creators
/// exactly one gets Created. Task context; may sleep.
Fat32CreateStatus Fat32CreateEmptyAtPath(const Volume* v, const char* path, DirEntry* out);
/// Files only: a directory is refused, empty or not (Fat32RmdirAtPath).
bool Fat32DeleteAtPath(const Volume* v, const char* path);
i64 Fat32TruncateAtPath(const Volume* v, const char* path, u64 new_size);
i64 Fat32AppendAtPath(const Volume* v, const char* path, const void* buf, u64 len);

/// Outcome of an identity-checked FAT32 mutation.
enum class Fat32CheckedStatus : u8
{
    Ok,      // identity matched and the operation was applied
    Stale,   // `path` is gone or names another file: NOTHING was modified
    IoError, // identity matched but the operation failed (or bad arguments)
};

/// Truncate (or zero-extend) the regular file at `path` to `new_size` iff it
/// is still the file incarnation (`slot_pos`, `slot_gen`); `slot_pos == 0`
/// skips the identity check (path-based truncate(2)). The identity check, the
/// truncate and the read-back of the live entry all run under ONE hold of the
/// volume's `Fat32VolumeGuard`, so a concurrent rename / unlink / recreate
/// cannot slip between check and truncate (the check-then-truncate race of
/// the open(O_TRUNC) / ftruncate callers). On `Ok`, `*out_before` (optional)
/// is the entry that was truncated and `*out_after` (optional) the live entry
/// after the truncate (same slot identity; size == new_size; first_cluster ==
/// 0 when new_size == 0). Directories return `Stale`. Thread-safe: takes the
/// volume lock (recursive for the owning task).
Fat32CheckedStatus Fat32TruncateChecked(const Volume* v, const char* path, u64 slot_pos, u64 slot_gen, u64 new_size,
                                        DirEntry* out_before, DirEntry* out_after);

/// Probe: does any open description / handle / mapping still reference the
/// file incarnation (`slot_pos`, `slot_gen`)? Slot generations are
/// kernel-wide unique, so the pair names one file on one volume. Called with
/// the volume's Fat32VolumeGuard held: must not touch FAT32 or sleep on I/O
/// (a short spinlock-protected scan is fine).
using Fat32IdentityInUseFn = bool (*)(u64 slot_pos, u64 slot_gen);

/// Told about every file whose content or directory slot is changing, for a
/// cache of file bytes: a write in place or a truncate leaves slot, generation
/// and write time as they were. `mount_incarnation` names the mount (never
/// reused); `slot_pos` the record, 0 = any file of that mount. Runs under the
/// volume's lock, inside the hold that does the change and before it returns,
/// also for a change that then fails. It must not sleep or call FAT32.
using Fat32FileChangedFn = void (*)(u64 mount_incarnation, u64 slot_pos);

/// Install the one hook. Idempotent; false (nothing installed) when another
/// function is already there.
bool Fat32RegisterFileChangedHook(Fat32FileChangedFn fn);

/// Register an identity probe (at most 4; idempotent per function). Returns
/// false when the registry is full. Registration is boot-time; lookups are
/// lock-free.
bool Fat32RegisterIdentityProbe(Fat32IdentityInUseFn fn);

/// Live entry of the file incarnation (`slot_pos`, `slot_gen`) WITHOUT a
/// path walk: a direct read of its directory record, validated by the slot
/// generation. POSIX semantics for open files: a file renamed since (the
/// rename moved its record; a forward maps the identity to the new record)
/// or unlinked since while still referenced (an orphan: record gone, chain
/// kept until the last holder is gone) still resolves. `out->slot_pos /
/// slot_gen` are the identity asked for (holders keep one identity for the
/// file's life); `out->name` is the 8.3 name (empty for an orphan). False
/// when the incarnation is gone. Takes the volume lock.
bool Fat32EntryAtSlot(const Volume* v, u64 slot_pos, u64 slot_gen, DirEntry* out);

/// The same entry, but `out->slot_pos / slot_gen` name the record the file
/// has NOW, as a path lookup of its present name returns them. An unlinked
/// file keeps the last ones it had, which no other file ever gets. For
/// comparing a holder's file with a path (fstat against stat); every
/// identity-addressed call still wants the identity the holder keeps.
bool Fat32CurrentEntryAtSlot(const Volume* v, u64 slot_pos, u64 slot_gen, DirEntry* out);

/// True when two identities name one file. Holders that opened it on either
/// side of a rename have different ones, so comparing the pairs is not enough.
/// Both are resolved in one volume-lock hold: between two, a rename could make
/// one file look like two. False when either incarnation is gone. No I/O.
bool Fat32SameFileAtSlots(const Volume* v, u64 a_pos, u64 a_gen, u64 b_pos, u64 b_gen);

/// Identity-addressed append / resize (no path): the same semantics as
/// Fat32AppendAtPath / Fat32TruncateAtPath on the file incarnation
/// (`slot_pos`, `slot_gen`), following renames and orphans like
/// Fat32EntryAtSlot. -1 when the incarnation is gone or on I/O error.
i64 Fat32AppendAtSlot(const Volume* v, u64 slot_pos, u64 slot_gen, const void* buf, u64 len);
i64 Fat32TruncateAtSlot(const Volume* v, u64 slot_pos, u64 slot_gen, u64 new_size);

/// End-of-file policy of Fat32WriteAtSlot.
enum class Fat32SlotWriteMode : u8
{
    /// Never changes the size: the write is clipped to the LIVE size (short
    /// count; 0 at or past EOF). Page-cache writeback.
    InPlaceClip,
    /// Extends past the live EOF only when offset <= live size; a larger
    /// offset returns -1 (no hole). Positional (pwrite-style) writes.
    ExtendNoHole,
    /// POSIX write past EOF: zero-extends to `offset` first, then writes.
    /// Cursor writes.
    ExtendWithHole,
};

/// Identity-addressed write that resolves the LIVE size and performs the
/// zero-extend, the in-file overwrite and the append under ONE hold of the
/// volume lock, so a truncate by another holder between the caller's size
/// snapshot and the write can never turn into -1 (Fat32WriteInPlace on a
/// stale snapshot refuses a write past the live size). Returns the bytes
/// written (a short count only for InPlaceClip or a partial append), -1 when
/// the incarnation is gone, is a directory, the mode refuses the offset, the
/// volume is full, or on I/O error; a failed write past the end takes its
/// zero-extension back, so the size is as before. `*out_size_before` (optional) receives the live size seen
/// under the lock before any extension; `*out_after` (optional) the live
/// entry after the write.
i64 Fat32WriteAtSlot(const Volume* v, u64 slot_pos, u64 slot_gen, u64 offset, const void* buf, u64 len,
                     Fat32SlotWriteMode mode, u64* out_size_before, DirEntry* out_after);

/// Drop forwards nobody references and free the chains of unlinked files
/// nobody references any more (lazy: holders release without calling into
/// FAT32; the next close / unlink / rename on the volume reaps). No-op when
/// nothing is tracked (one relaxed load). Task context, no spinlock held.
void Fat32ReapUnreferenced(const Volume* v);

/// Disk space, in `block_bytes` units rounded up per file, of the unlinked but
/// still open files on `v` that a quota counts against `uid`. 0 when `v` is
/// null. Takes the volume lock when anything is tracked; task context.
u64 Fat32OrphanBlocks(const Volume* v, u32 uid, u32 block_bytes);

/// True iff `pred` holds for the live incarnation (`slot_pos`, `slot_gen`)
/// itself or for an older identity a rename forward maps to it (a holder
/// keeps the identity it opened, so after a rename it is known only by the
/// old one). `pred` follows the Fat32IdentityInUseFn contract: it runs under
/// the volume lock and must not touch FAT32 or sleep. Used by the Win32
/// share-delete check (fs/win32_fat32_holds.h). Takes the volume lock.
bool Fat32IdentityMatchesWithForwards(const Volume* v, u64 slot_pos, u64 slot_gen, Fat32IdentityInUseFn pred);

/// Veto hook of the guarded delete / rename below. Runs under the volume's
/// Fat32VolumeGuard with the resolved entry `e` of a regular file that the
/// operation would unlink (or move); returning false vetoes the operation and
/// nothing is modified. It may call Fat32IdentityMatchesWithForwards (the
/// guard is recursive for the owning task) and take leaf spinlocks; it must
/// not modify the volume or sleep on anything but the volume lock.
using Fat32MutationAllowFn = bool (*)(const Volume* v, const DirEntry& e, void* ctx);

/// Outcome of a guarded delete / rename.
enum class Fat32GuardedStatus : u8
{
    Ok,     // checked and applied
    Vetoed, // `allow` refused an entry: NOTHING was modified
    Failed, // missing path, bad arguments, I/O error (as the unguarded op)
};

/// Fat32DeleteAtPath, with the lookup of `path`, the `allow` check of the
/// regular file it names and the unlink all under ONE hold of the volume
/// guard: no open / rename / unlink can slip between the check and the
/// delete. A directory is not offered to `allow`; the call fails.
Fat32GuardedStatus Fat32DeleteAtPathIf(const Volume* v, const char* path, Fat32MutationAllowFn allow, void* ctx);

/// Fat32RenameAtPathOverwrite under one guard hold with the same contract:
/// `allow` sees the source (if a regular file) and an existing destination
/// regular file the rename would replace (unless it is the source itself).
Fat32GuardedStatus Fat32RenameAtPathOverwriteIf(const Volume* v, const char* src_path, const char* dst_path,
                                                Fat32MutationAllowFn allow, void* ctx);

/// Path-resolved write that grows the cluster chain when `offset
/// + len` exceeds the file's current size. Returns bytes written
/// or -1. Distinct from `Fat32WriteInPlace` (which bounds the
/// write to the existing size and never touches the FAT). Sparse
/// writes (offset > current size) are rejected — caller can grow
/// the file with zeros explicitly via `Fat32TruncateAtPath`.
i64 Fat32WriteAtPath(const Volume* v, const char* path, u64 offset, const void* buf, u64 len);

/// Create a new directory at `path`. The parent directory must
/// exist; the basename must not collide with an existing entry.
/// Seeds the new directory with the required "." and ".." self
/// / parent entries per spec, then plants an attr=0x10 directory
/// entry in the parent (with LFN fragments emitted when the
/// basename doesn't fit 8.3).
///
/// Returns true on success, false on validation / allocation /
/// I/O error.
bool Fat32MkdirAtPath(const Volume* v, const char* path);

enum class Fat32ReplaceStatus : u8
{
    Committed,
    CommittedStagingRetained,
    OldPreserved,
    RecoveryStaged,
    Invalid,
};

/// Replace one regular file using `staging_path` as a verified recovery copy.
/// The staging and final paths must be distinct. The new bytes are created,
/// read back byte-for-byte, and flushed at the staging name before the old
/// final path is touched. If final creation/readback then fails,
/// `RecoveryStaged` guarantees the verified staging file remains available.
/// `OldPreserved` means failure occurred before the old final was removed.
/// `CommittedStagingRetained` means the final is verified but cleanup of the
/// duplicate staging name failed. The whole sequence holds the volume's
/// `Fat32VolumeGuard`, so two callers on the same volume cannot interleave
/// their delete/create phases while other volumes proceed in parallel.
Fat32ReplaceStatus Fat32ReplaceAtPathPreservingOld(const Volume* v, const char* final_path, const char* staging_path,
                                                   const void* buf, u64 len);

/// Room for the folder part of a path (its NUL included, leading '/' left out)
/// in every call that creates, changes, renames or removes the entry at a path;
/// a longer one fails. Lookups and listings have no such limit, so whatever
/// moves entries without touching them must check it (trash::DirMove does).
inline constexpr u32 kParentPathCap = 256;

/// Rename or move the regular file `src_path` to `dst_path` (both
/// volume-relative, leading '/' tolerated) by moving its directory record:
/// the cluster chain stays, no data is copied, open descriptions follow.
/// Refuses a directory (Fat32RenameDirAtPath) and an existing destination.
/// A power cut leaves the old name, the new name, or both; the next mount
/// drops one of a pair. False = refused or an I/O error.
bool Fat32RenameAtPath(const Volume* v, const char* src_path, const char* dst_path);

/// Rename or move the directory `src_path` to `dst_path` in place, in a
/// handful of sector writes whatever the folder holds. First cluster, times
/// and attributes are kept, ".." follows a new parent, and files open inside
/// stay open. A new name that differs only in letter case is allowed.
/// Refuses the root, a destination that exists or lies inside `src_path`, a
/// system-reserved path, and a folder whose dot records are damaged.
/// False = refused, or an I/O error: then the old name is back, or, when the
/// device failed that as well, both names show and the volume is read-only.
/// After a power cut the next mount shows the whole folder under the old or
/// the new name (wiki/filesystem/FAT32.md "Crash consistency").
///
/// It checks these two paths only. A caller must check every entry inside the
/// folder first, as trash::DirMove does: rules on paths (canary files, protected
/// persistence paths) under the old and new path, and kParentPathCap.
bool Fat32RenameDirAtPath(const Volume* v, const char* src_path, const char* dst_path);

/// Overwrite-capable rename variant (POSIX rename(2) / atomic-replace
/// semantics): if `dst_path` already exists as a regular file, replaces it
/// after staging the source bytes in RAM. Refuses overwriting a directory.
bool Fat32RenameAtPathOverwrite(const Volume* v, const char* src_path, const char* dst_path);

/// Remove an empty directory at `path`. Refuses if the directory
/// still contains any entries beyond the "." / ".." self and
/// parent records. Frees the directory's cluster chain and marks
/// the parent's entry (+ any LFN fragments that precede it)
/// deleted.
///
/// Returns true on success. false on "not a directory", "not
/// empty", "not found", or I/O error.
bool Fat32RmdirAtPath(const Volume* v, const char* path);

/// Boot-time self-test. Calls `Fat32Probe` on every registered
/// block device; partitions that aren't FAT32 are expected to fail
/// and are logged as "not FAT32" (no failure shout). PASS
/// criterion: at least one volume's root contains a file AND
/// the seed file HELLO.TXT reads back exactly as the image-
/// builder wrote it.
void Fat32SelfTest();

/// Ownership-gate self-test, on a private RAM disk. Verifies that a
/// DuetOS-formatted volume is adopted (and recognised by
/// `Fat32VolumeIsDuetOsOwned`) while a FAT32 volume lacking the DuetOS
/// markers is NOT adopted into the registry. Runs unconditionally
/// (no emulator skip) — it never touches the emulated NVMe/AHCI MMIO
/// path, so it's cheap under QEMU and gates CI. This is the regression
/// guard for the foreign-volume-adoption bug.
void Fat32OwnershipSelfTest();

/// Report an active holder of any FAT32 volume or mount-table mutex: the
/// owning task id and the return address of the site that acquired it.
/// Writes `~0ull` / 0 when all FAT32 mutexes are free. Scans every per-volume
/// lock slot and the mount-table lock via tear-free seqlocks (read-only and
/// lock-free; intended for diagnostics such as hung-task reports and panic
/// dumps).
void Fat32DriverLockOwner(u64* tid_out, u64* acquire_rip_out);

/// What Fat32FreezeForShutdown did, counted per writable volume.
struct Fat32FreezeResult
{
    u32 clean; ///< marked clean on disk
    u32 dirty; ///< frozen but left marked dirty (needs fsck, or an I/O error)
    u32 busy;  ///< its lock was not free in time: not frozen, left as it is
};

/// Last FAT32 writes before a reboot or power-off: for every writable volume,
/// free the files that were unlinked while open, make everything durable, set
/// the clean-shutdown bit, and turn the volume read-only so nothing written
/// later (log drain, running programs) can make the bit a lie. A volume that
/// was mounted dirty, leaked clusters or has shared chains is never marked
/// clean. One way: do not use it on a path that keeps running, such as S3.
/// Task context; waits at most 2 s per volume for its lock.
Fat32FreezeResult Fat32FreezeForShutdown();

/// Drop the in-memory volume registry. Used by the
/// `fs/fat32` fault-domain teardown so a subsequent `Fat32Probe`
/// re-walks the block layer cleanly. The on-disk content is left
/// alone; only the registry-level snapshots
/// (`g_volumes` / `Fat32VolumeCount`) are cleared. Any lock state
/// is unaffected — callers must not hold a `Fat32VolumeGuard` or
/// `Fat32MountGuard` when they invoke this. Always succeeds.
::duetos::core::Result<void> Fat32Shutdown();

/// Drop a single volume — the one whose `block_handle` matches — from
/// the in-memory registry, compacting the remaining entries down. The
/// on-disk content is untouched. Returns true if a matching volume was
/// found and removed, false otherwise. Used to retract a transient
/// fixture (e.g. the ownership self-test's RAM disk) so it can never be
/// observed as `Fat32Volume(0)` by later boot/persistence paths.
bool Fat32ForgetVolume(u32 block_handle);

/// Generation-checked sibling of `Fat32ForgetVolume`: drops a mounted volume
/// only when its `block_handle` AND captured `block_generation` match
/// `(block_handle, expected_generation)` (`expected_generation != 0`). Never
/// forgets a replacement disk that recycled `block_handle`.
bool Fat32ForgetVolumeForGeneration(u32 block_handle, u32 expected_generation);

/// Give back one claim that `Fat32MountForeignReadOnly` took on the volume at
/// registry slot `index`; the last one forgets the volume, unless Fat32Probe
/// handed it out too. `incarnation` is the one the mount reported: a slot that
/// holds another volume by now is left alone. Returns false, changing nothing,
/// for that, for slot 0, for a volume that was mounted writable and when there
/// is no claim, so a foreign-mount teardown can never retract the RW system
/// volume that shares its block handle (Fat32ForgetVolume matches the first
/// slot with that handle).
bool Fat32ReleaseForeignVolume(u32 index, u64 incarnation);

/// Lay down a fresh FAT32 file system on `block_handle` starting
/// at the partition's LBA 0. Pre-conditions:
///   - The handle is writable (`BlockDeviceIsWritable`).
///   - `partition_sector_count >= 65600` — enough room for one
///     reserved + two FATs + the data area's first cluster.
///     mkfs.fat refuses anything below ~32 MiB at 512 b/sector;
///     we pick the same floor.
///
/// Lays down per Microsoft FAT spec:
///   - LBA 0: BPB / boot sector with the canonical "FAT32   "
///     filesystem-type byte string and 0x55 0xAA at the tail.
///   - LBA 1: FSInfo (free count + next-free hint).
///   - LBA 6: backup boot sector (mirrors LBA 0 byte-for-byte).
///   - LBA `reserved`..`reserved + fat_size - 1`: FAT #1, zeroed
///     except for the reserved entries [0]=0x0FFFFFF8,
///     [1]=0x0FFFFFFF and the root cluster's EOC marker at [2].
///   - LBA `reserved + fat_size`..end of FAT #2: FAT #2 (mirror).
///   - First data cluster (cluster 2): zeroed.
///
/// Returns true on success; false (with a one-line klog reason)
/// on any precondition violation or block-write failure.
///
/// **DESTRUCTIVE.** Caller is responsible for the user-typed
/// confirmation step before reaching here.
bool Fat32Format(u32 block_handle, u64 partition_sector_count);

/// Generation-checked sibling of `Fat32Format`: routes every format write
/// through `BlockDeviceWriteForGeneration(..., expected_generation, ...)` and
/// refuses if `expected_generation == 0` or the handle changed.
/// `progress` (nullptr = none) is called after every write of the FATs and the
/// root cluster, at most 64 KiB each, with the bytes written so far and in all.
/// It may sleep; the mount-table lock is held meanwhile, so it must not probe,
/// mount or format a FAT32 volume.
using Fat32FormatProgressFn = void (*)(void* ctx, u64 done, u64 total);
bool Fat32FormatForGeneration(u32 block_handle, u32 expected_generation, u64 partition_sector_count,
                              Fat32FormatProgressFn progress = nullptr, void* progress_ctx = nullptr);

} // namespace duetos::fs::fat32
