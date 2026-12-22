#pragma once

#include "util/types.h"

/*
 * DuetOS GPT partition parser — v0.
 *
 * Reads the Protective MBR + primary GPT header + partition entry
 * array from a block device and records every non-empty partition.
 * No mount logic and no filesystem probing — this module's job is
 * strictly "turn a disk handle into a list of (first_lba, last_lba,
 * type_guid, name) tuples" so the next stage (FAT32 mount) can pick
 * a partition and hand it to the filesystem driver.
 *
 * Scope limits (v0):
 *   - Primary header only. If the primary is corrupt the parse
 *     fails rather than falling back to the backup at the last
 *     LBA. Disks in that state are either brand-new or already
 *     hosed; either way, manual intervention is appropriate.
 *   - 128 partition entries × 128 bytes (the UEFI spec's canonical
 *     layout — every mkfs / fdisk / parted variant produces this).
 *     Custom entry sizes are rejected.
 *   - A disk with an ordinary MBR partition table is not a GPT disk:
 *     the probe returns false and records no Disk. It does register one
 *     read-only partition view per primary and logical partition
 *     (mbr_parse.h), so filesystems on USB sticks, SD cards and older
 *     disks can be probed and mounted.
 *   - CRC32-IEEE validation on both header and entry array.
 *     Header CRC covers the header with the CRC field zeroed.
 *     Entries CRC covers num_entries * entry_size bytes.
 *
 * Context: kernel. Safe to call from task context; issues block
 * I/O which is currently polling-mode synchronous.
 */

namespace duetos::fs::gpt
{

/// Size of a GPT GUID in bytes. Binary form — byte order is little-
/// endian for the first three fields (u32, u16, u16) and big-endian
/// for the last two (u8[2], u8[6]) per UEFI spec §5.3.1. We store
/// them raw and compare byte-wise; string rendering goes through
/// `FormatGuid` below.
inline constexpr u32 kGuidBytes = 16;

/// Length of a canonical mixed-endian GUID string (8-4-4-4-12 hex
/// + 4 hyphens), without the trailing NUL.
inline constexpr u32 kGuidStringLen = 36;

/// Render a 16-byte GUID as a mixed-endian hex string into
/// `out_buf` (≥ kGuidStringLen + 1 bytes — the helper writes a
/// trailing '\0'). Layout matches what mkfs / parted print:
/// the first three fields are little-endian-decoded, the last
/// two are big-endian. Output is uppercase hex with hyphens at
/// the canonical positions (8-4-4-4-12). No-op (writes "" if
/// buf_cap > 0) on null pointers or undersized buffers.
void FormatGuid(const u8 guid[kGuidBytes], char* out_buf, u32 buf_cap);

/// Partition name length in UTF-16 code units. Stored as raw bytes
/// (144 bytes total) in the entry; this field reports the code-
/// unit count. v0 does NOT decode UTF-16 — we store the raw bytes.
inline constexpr u32 kPartitionNameChars = 36;

/// Max partitions we record per disk. Real disks rarely exceed 8;
/// 16 covers the ESP + swap + root + home + data pattern with
/// plenty of headroom.
inline constexpr u32 kMaxPartitionsPerDisk = 16;

/// Max disks we can track. One per block device is plenty —
/// `kMaxDevices` in the block layer is 16, matching.
inline constexpr u32 kMaxDisks = 8;

struct Partition
{
    u64 first_lba;
    u64 last_lba; // inclusive per UEFI spec
    u64 attributes;
    u8 type_guid[kGuidBytes];
    u8 unique_guid[kGuidBytes];
    // UTF-16LE partition name, NUL-padded. Not decoded in v0 —
    // higher layers that want a printable name decode on demand.
    u8 name_utf16le[kPartitionNameChars * 2];
};

struct Disk
{
    u32 block_handle;
    // BlockDeviceGeneration(block_handle) when the table was read. A detach
    // (unregister, which also drops the partition views) or a reattach bumps
    // the handle's generation, so a record whose generation no longer
    // matches describes a disk that is gone or was re-attached: it is stale.
    u32 block_generation;
    u32 partition_count; // non-empty entries
    u64 disk_sector_count;
    u32 sector_size;
    u8 disk_guid[kGuidBytes];
    Partition partitions[kMaxPartitionsPerDisk];
    // The partition-view block device `GptProbe` registered for each entry
    // and that view's BlockDeviceGeneration at registration. A failed
    // register leaves kBlockHandleInvalid (drivers/storage/block.h) and
    // generation 0. Read through `GptPartitionBlockHandle`, which also
    // rejects a view that was unregistered (or its slot reused) since.
    u32 partition_block_handles[kMaxPartitionsPerDisk];
    u32 partition_block_generations[kMaxPartitionsPerDisk];
};

/// Parse the GPT on `block_handle`. On success, `*out_index` receives
/// the index of the newly-registered Disk record and the function
/// returns true. On any failure — unreadable MBR, missing 0xAA55,
/// missing "EFI PART" magic, CRC mismatch, out-of-range LBAs — the
/// function logs a diagnostic and returns false. A disk with an MBR
/// partition table also returns false, with its read-only partition views
/// registered (once per block generation; a later GPT retires them).
///
/// Reprobing an already-probed handle validates the new GPT first, then
/// retires all prior disk records and unregisters their live partition views
/// for `block_handle` before publishing the replacement record in place, so no
/// duplicate live partition views survive and repeated reprobes never exhaust
/// `kMaxDisks`. Serialised by the caller (the storage-pass mutex,
/// fs/system_volume.h): static scratch, no lock.
bool GptProbe(u32 block_handle, u32* out_index);

/// Generation-checked sibling of `GptProbe`: pins all reads, partition-view
/// registrations, and crash-dump ownership grants to `expected_generation`
/// (must be non-zero). Fails closed if the handle detached or was replaced.
bool GptProbeForGeneration(u32 block_handle, u32 expected_generation, u32* out_index);

/// Record slots in use (live and stale). Indices `0 .. count-1` are valid
/// arguments to `GptDisk`.
u32 GptDiskCount();

/// Accessor. Returns nullptr on an out-of-range index and for a stale
/// record (its disk detached or re-attached since the probe), so a caller
/// never trusts a partition table the handle no longer carries. Task context
/// (reads the block registry under its spinlock).
const Disk* GptDisk(u32 index);

/// The partition-view block handle `GptProbe` registered for partition
/// `part_index` (0-based, table order) of record `disk_index`. Returns true
/// and writes `*out_handle` only while the record is live (`GptDisk`), the
/// view registered, and the view still carries the block generation it was
/// registered at (never unregistered, slot not reused). False otherwise,
/// with `*out_handle` untouched.
///
/// A caller that needs a block device for a partition takes this view
/// instead of registering a second one over the same LBAs: two devices over
/// one range let the FAT32 layer adopt two `Volume`s (two locks, two FAT
/// caches, two allocation rovers) that both write the same sectors.
/// Serialised like `GptProbe` (the storage-pass mutex, fs/system_volume.h);
/// task context (reads the block registry under its spinlock).
bool GptPartitionBlockHandle(u32 disk_index, u32 part_index, u32* out_handle, u32* out_generation = nullptr);

/// Probe every currently-registered block device (captured up front so
/// registered `<parent>p<N>` partitions are not recursively probed) for
/// a GPT layout, skipping handles already attempted at their current
/// block generation (a re-attached disk is probed again). Must run unconditionally at boot (including Release builds)
/// so GPT partitions are exposed as block devices before filesystem probing.
void GptProbeAllBlockDevices();

/// Boot-time self-test: ensures GPT block devices have been probed,
/// then exercises `GptInitDisk` -> `GptProbe` on a transient RAM disk
/// and verifies crash-dump reservation bounds math.
void GptSelfTest();

/// One partition's worth of input to `GptInitDisk`. Caller fills
/// type_guid + unique_guid (must come from the entropy pool — the
/// disk-installer plan mandates a freshly-random unique GUID per
/// partition), the inclusive LBA range, attributes (typically 0),
/// and the UTF-16LE name padded to 72 bytes.
struct PartitionSpec
{
    const u8* type_guid;   // 16 bytes
    const u8* unique_guid; // 16 bytes
    u64 first_lba;
    u64 last_lba; // inclusive
    u64 attributes;
    const u8* name_utf16le; // 72 bytes (kPartitionNameChars × 2), zero-padded
};

/// Lay down a fresh GPT on `block_handle`: PMBR at LBA 0, primary
/// header at LBA 1, primary entries array at LBA 2..33, partition
/// data area, backup entries at LBA N-33..N-2, backup header at
/// LBA N-1. Header + entries-array CRC32s are computed and stored
/// per UEFI 2.10 §5.3.
///
/// Pre-conditions:
///   - The handle is writable (`BlockDeviceIsWritable`).
///   - `disk_sector_count >= 67` (1 PMBR + 1 header + 32 entries +
///     1 data + 32 backup entries + 1 backup header — minimum
///     viable disk).
///   - `part_count <= kCanonicalPartitionCount` (128).
///   - Every `parts[i].first_lba >= 34` and `last_lba <= disk_sector_count - 34`.
///   - `disk_guid` is a 16-byte buffer containing a freshly-random GUID.
///
/// **DESTRUCTIVE.** This is the disk-installer's GPT-write entry
/// point — calling it on a disk with existing data overwrites
/// the partition table. Caller is responsible for the user-
/// confirmation step (`disk-installer-plan.md` mandates a typed
/// "ERASE" confirmation before reaching here).
///
/// Returns true on success; false (with a one-line klog reason)
/// on any precondition violation or block-write failure.
bool GptInitDisk(u32 block_handle, u64 disk_sector_count, const u8 disk_guid[kGuidBytes], const PartitionSpec* parts,
                 u32 part_count);

/// Generation-checked sibling of `GptInitDisk`: routes every GPT sector write
/// through `BlockDeviceWriteForGeneration(..., expected_generation, ...)` and
/// fails closed if `expected_generation == 0` or the handle changed.
bool GptInitDiskForGeneration(u32 block_handle, u32 expected_generation, u64 disk_sector_count,
                              const u8 disk_guid[kGuidBytes], const PartitionSpec* parts, u32 part_count);

inline constexpr u32 kCanonicalPartitionCount = 128;
inline constexpr u32 kCanonicalEntryBytes = 128;

/// DuetOS-private partition type GUID for crash-dump regions.
/// Picked so the printable bytes spell "DUETOSCRAS H_DUMP" — a
/// disk-installer that lays down GPT can mark a 4 MiB tail
/// partition with this type, and the panic-time dump path will
/// discover it via GptFindCrashDumpRegion instead of trusting
/// the last 4 MiB of the namespace to be unused.
///
/// Bytes are stored as an UEFI-canonical mixed-endian GUID:
///   44554554-4F53-4352-4153-485F44554D50
/// Field 1 (u32) and field 2/3 (u16) appear little-endian on
/// disk; fields 4/5 are byte-arrays that appear big-endian.
inline constexpr u8 kDuetCrashDumpTypeGuid[kGuidBytes] = {
    0x54, 0x45, 0x55, 0x44,             // u32 LE: 0x44554554
    0x53, 0x4F,                         // u16 LE: 0x4F53
    0x52, 0x43,                         // u16 LE: 0x4352
    0x41, 0x53,                         // u8[2] BE: 0x41 0x53
    0x48, 0x5F, 0x44, 0x55, 0x4D, 0x50, // u8[6] BE: 0x48 0x5F 0x44 0x55 0x4D 0x50
};

/// DuetOS-private partition type GUID for DuetFS system partitions.
/// Picked so the printable bytes spell "DUETOSDU ETOSDUET" — a
/// disk-installer that lays down GPT and chooses DuetFS for the
/// system partition marks the entry with this type so external
/// tooling (and a future DuetFS bootloader chain) can identify
/// the volume without probing every FAT-shaped partition.
///
/// Bytes are stored as an UEFI-canonical mixed-endian GUID:
///   44554554-4F53-4475-4554-4F53445545544F
inline constexpr u8 kDuetFsTypeGuid[kGuidBytes] = {
    0x54, 0x45, 0x55, 0x44,             // u32 LE: 0x44554554 ("DUET")
    0x53, 0x4F,                         // u16 LE: 0x4F53     ("OS")
    0x75, 0x44,                         // u16 LE: 0x4475     ("Du")
    0x45, 0x54,                         // u8[2] BE: 0x45 0x54 ("ET")
    0x4F, 0x53, 0x44, 0x55, 0x45, 0x54, // u8[6] BE:           ("OSDUET")
};

/// Search the newest probed Disk record for `block_handle` matching the
/// handle's current live generation (verified via the lock-free panic-safe
/// `BlockDeviceLiveGenerationPanic` snapshot) for a partition whose type_guid
/// matches `kDuetCrashDumpTypeGuid`. Stops at the newest record for
/// `block_handle` -- never falls through to an older disk's record when a
/// replacement disk has no crash-dump partition.
///
/// There is deliberately NO "tail of namespace" fallback: the crash-
/// dump persist path writes ONLY into a region DuetOS positively owns
/// (a partition the installer laid with kDuetCrashDumpTypeGuid). On a
/// disk DuetOS didn't partition, a miss means "no disk persistence" —
/// the serial/debugcon copy of the dump still emits. See the storage
/// drivers' DumpReservedLba functions.
bool GptFindCrashDumpRegion(u32 block_handle, u64* first_lba_out, u64* sector_count_out);

/// Explicit-generation sibling of `GptFindCrashDumpRegion`: requires
/// `expected_generation != 0` and checks only the newest record of
/// `block_handle` against `expected_generation`.
bool GptFindCrashDumpRegionForGeneration(u32 block_handle, u32 expected_generation, u64* first_lba_out,
                                         u64* sector_count_out);

/// Sanity-bound a crash-dump reservation before a driver trusts it for
/// a panic write. Returns true iff [first_lba, first_lba+sector_count)
/// on a `device_sectors`-sector device is:
///   - at least `min_sectors` long,
///   - starts at/after the first usable LBA (LBA 34 — past the
///     protective MBR + primary GPT header + 32-sector entry array),
///   - ends at/before the last usable LBA (before the 33-sector backup
///     GPT header+entries at the device tail),
///   - free of integer overflow in first+count.
/// A region failing any check must be treated by the caller as "no
/// reservation" (return 0) so a malformed or hostile GPT entry can
/// never steer a panic write into user data or the backup GPT. Pure
/// arithmetic — safe to call from panic context.
bool GptCrashDumpRegionSane(u64 first_lba, u64 sector_count, u64 device_sectors, u64 min_sectors);

} // namespace duetos::fs::gpt
