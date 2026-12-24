/*
 * DuetOS — NTFS driver, v0 probe + $MFT system-record walk.
 *
 * The byte-parsing layer lives in Rust (`kernel/fs/ntfs_rust`):
 * boot-sector validation, MFT record header decode, resident
 * $FILE_NAME attribute walk, and mapping-pairs runlist decode.
 * This C++ TU owns block I/O, the per-volume registry, scratch
 * buffers, logging, and the UTF-16 → ASCII glyph filter.
 */

#include "fs/ntfs.h"
#include "fs/ntfs_internal.h"

#include "arch/x86_64/serial.h"
#include "drivers/storage/block.h"
#include "fs/ntfs_bounds.h"
#include "fs/ntfs_rust/include/ntfs_rust.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "sync/lockdep.h"
#include "util/unicode.h"

namespace duetos::fs::ntfs
{

namespace internal
{

void ByteZero(void* dst, u64 n)
{
    auto* d = static_cast<volatile u8*>(dst);
    for (u64 i = 0; i < n; ++i)
        d[i] = 0;
}

void ByteCopy(void* dst, const void* src, u64 n)
{
    auto* d = static_cast<u8*>(dst);
    const auto* s = static_cast<const u8*>(src);
    for (u64 i = 0; i < n; ++i)
        d[i] = s[i];
}

constinit sched::Mutex g_ntfs_mutex = {
    .owner = nullptr, .waiters = {}, .class_id = duetos::sync::kLockClassUnclassified};

alignas(16) constinit u8 g_scratch[4096] = {};
// MFT records are typically 1024 bytes; give ourselves headroom for
// 4096-byte records (some modern formats).
alignas(16) constinit u8 g_mft_scratch[4096] = {};

// Per-volume scratch for a single fixed-up MFT record, one streaming
// file-data window, one $INDEX_ALLOCATION INDX block, and one
// non-resident $BITMAP buffer. Module-private, single-threaded
// boot/probe context (no per-lookup heap allocation, and no large
// buffers ever land on the caller's stack).
alignas(16) constinit u8 g_rec_scratch[kMaxMftRecordSize] = {};
alignas(16) constinit u8 g_data_scratch[kMaxFileReadBytes] = {};
alignas(16) constinit u8 g_indx_scratch[kMaxIndexBlockSize] = {};
alignas(16) constinit u8 g_bitmap_scratch[kMaxIndexBitmapBytes] = {};

constinit IndexStream g_index_stream = {};
constinit IndexStream g_bitmap_stream = {};

} // namespace internal

using namespace internal;

namespace
{

// Every transfer of a volume names the device generation it was probed on: a
// block handle is a slot number, and after a hot swap it names another disk.
i32 VolRead(const Volume& v, u64 lba, u32 count, void* buf)
{
    return drivers::storage::BlockDeviceReadForGeneration(v.block_handle, v.block_generation, lba, count, buf);
}

constinit Volume g_volumes[kMaxVolumes] = {};
u32 g_volume_count = 0;

// Decode the resident $FILE_NAME UTF-16 name into the caller's
// ASCII buffer using the project's safe-glyph filter. Returns true
// if at least one code unit decoded into a printable ASCII glyph.
bool DecodeFileName(const u8* rec, u64 rec_len, const DuetosNtfsFileNameSpan& span, char* out_name, u64 out_cap)
{
    if (span.ok == 0 || out_cap == 0)
        return false;
    u64 write_pos = 0;
    for (u32 u = 0; u < span.utf16_units; ++u)
    {
        const u64 byte_off = static_cast<u64>(span.utf16_offset) + static_cast<u64>(u) * 2;
        // Bound the read against the MFT record we were handed. A
        // malformed $FILE_NAME span from the Rust parser would
        // otherwise let this read past the scratch buffer's end.
        if (byte_off + 1 >= rec_len)
            break;
        const u16 cp = LoadLe16(rec + byte_off);
        const char c = duetos::util::Utf16CpToSafeAscii(u32(cp));
        if (c == '\0')
            break;
        if (write_pos + 1 < out_cap)
            out_name[write_pos++] = c;
    }
    out_name[write_pos] = '\0';
    return write_pos > 0;
}

} // namespace

namespace internal
{

void WalkSystemRecords(Volume& v)
{
    v.system_record_count = 0;
    if (v.mft_record_size == 0 || v.mft_record_size > sizeof(g_mft_scratch))
    {
        arch::SerialWrite("[ntfs]   mft record size out of supported range, skipping walk\n");
        return;
    }
    if (v.bytes_per_sector == 0)
        return;
    const u32 bps = v.bytes_per_sector;
    const u32 sectors_per_record = v.mft_record_size / bps;
    if (sectors_per_record == 0 || (v.mft_record_size % bps) != 0)
        return;
    u64 mft_start_lba = 0;
    if (MulOverflowU64(v.mft_lcn, v.sectors_per_cluster, &mft_start_lba))
        return;

    for (u32 i = 0; i < kMaxMftRecords && v.system_record_count < kMaxMftRecords; ++i)
    {
        u64 rec_off_sectors = 0;
        u64 rec_lba = 0;
        if (MulOverflowU64(u64(i), sectors_per_record, &rec_off_sectors) ||
            AddOverflowU64(mft_start_lba, rec_off_sectors, &rec_lba))
            break;
        const i32 rc = VolRead(v, rec_lba, sectors_per_record, g_mft_scratch);
        if (rc < 0)
            break;

        DuetosNtfsMftRecordHeader hdr{};
        if (!duetos_ntfs_parse_mft_record_header(g_mft_scratch, v.mft_record_size, v.mft_record_size, &hdr))
        {
            // Not a "FILE" record (or truncated) — leave the slot
            // unconsumed and continue.
            continue;
        }

        MftEntry& slot = v.system_records[v.system_record_count++];
        ByteZero(&slot, sizeof(slot));
        slot.record_num = i;
        slot.in_use = hdr.in_use != 0;
        slot.is_directory = hdr.is_directory != 0;

        DuetosNtfsFileNameSpan span{};
        const bool got_name =
            duetos_ntfs_find_resident_file_name(g_mft_scratch, v.mft_record_size, v.mft_record_size, &span) &&
            DecodeFileName(g_mft_scratch, v.mft_record_size, span, slot.name, sizeof(slot.name));
        if (!got_name)
        {
            slot.name[0] = '?';
            slot.name[1] = '\0';
        }
        arch::SerialWrite("[ntfs]   mft#");
        arch::SerialWriteHex(i);
        arch::SerialWrite(" name=");
        arch::SerialWrite(slot.name);
        arch::SerialWrite(slot.is_directory ? " (dir)" : " (file)");
        arch::SerialWrite(slot.in_use ? "" : " [deleted]");
        arch::SerialWrite("\n");
    }
    arch::SerialWrite("[ntfs]   parsed ");
    arch::SerialWriteHex(v.system_record_count);
    arch::SerialWrite(" system records\n");

    // Cache $MFT record 0's runlist and metadata LSN when present so
    // reads/writes follow multi-run $MFT growth without extra I/O.
    if (NtfsReadMftRecord(v, 0, g_mft_scratch))
    {
        DataLocation mft_loc{};
        if (NtfsResolveData(v, g_mft_scratch, &mft_loc) && mft_loc.valid && !mft_loc.resident)
            v.mft_data = mft_loc;
        const u64 rec0_lsn = LoadLe64(g_mft_scratch + 0x08);
        if (rec0_lsn > v.journal_lsn)
            v.journal_lsn = rec0_lsn;
    }
}

} // namespace internal

bool NtfsVolumeIsDuetOsOwned(const Volume* v)
{
    return v != nullptr && v->volume_serial == kDuetOsVolumeSerial;
}

bool NtfsVolumeIsWritable(const Volume* v)
{
    return NtfsVolumeIsDuetOsOwned(v) && !v->read_only && drivers::storage::BlockDeviceIsWritable(v->block_handle);
}

::duetos::core::Result<u32> NtfsProbe(u32 block_handle)
{
    NtfsGuard guard;
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (block_handle >= drivers::storage::BlockDeviceCount())
        return Err{ErrorCode::InvalidArgument};
    // Sampled first: if the device is swapped before a read below, it fails.
    const u32 generation = drivers::storage::BlockDeviceGeneration(block_handle);
    if (generation == 0u)
        return Err{ErrorCode::NotFound};
    const u32 sector_size = drivers::storage::BlockDeviceSectorSize(block_handle);
    if (!IsPowerOfTwoU32(sector_size) || sector_size < 512 || sector_size > sizeof(g_scratch))
        return Err{ErrorCode::NotFound};
    const i32 rc =
        drivers::storage::BlockDeviceReadForGeneration(block_handle, generation, kBootSectorLba, 1, g_scratch);
    if (rc < 0)
        return Err{ErrorCode::IoError};

    DuetosNtfsBootSector bs{};
    if (!duetos_ntfs_parse_boot_sector(g_scratch, sector_size, &bs))
        return Err{ErrorCode::NotFound};
    if (bs.ok == 0)
        return Err{ErrorCode::NotFound};

    // Require VBR bytes_per_sector to match the underlying block device's
    // native sector size so BlockDeviceRead sector counts can never overrun
    // scratch buffers (e.g. 512B VBR on a 4Kn disk) or under-read stale RAM.
    if (!ValidateNtfsSectorGeometry(bs.bytes_per_sector, sector_size, bs.sectors_per_cluster,
                                    static_cast<u32>(sizeof(g_scratch))))
        return Err{ErrorCode::Corrupt};

    // The volume cannot be larger than the device. Every later cluster bound
    // (and so the length of a bitmap walk) comes from this number.
    if (bs.total_sectors == 0 || bs.total_sectors > drivers::storage::BlockDeviceSectorCount(block_handle))
        return Err{ErrorCode::Corrupt};

    u64 mft_start_lba = 0;
    if (MulOverflowU64(bs.mft_lcn, bs.sectors_per_cluster, &mft_start_lba))
        return Err{ErrorCode::Corrupt};
    const u32 bytes_per_cluster = u32(bs.bytes_per_sector) * u32(bs.sectors_per_cluster);
    const u32 mft_rec_size = duetos_ntfs_decode_mft_record_size(bs.clusters_per_mft_record, bytes_per_cluster);
    if (mft_rec_size == 0 || mft_rec_size > kMaxMftRecordSize || (mft_rec_size % bs.bytes_per_sector) != 0)
        return Err{ErrorCode::Corrupt};

    u32 slot_idx = g_volume_count;
    bool reusing_slot = false;
    for (u32 i = 0; i < g_volume_count; ++i)
    {
        if (g_volumes[i].block_handle == block_handle)
        {
            slot_idx = i;
            reusing_slot = true;
            break;
        }
    }
    if (!reusing_slot && g_volume_count >= kMaxVolumes)
        return Err{ErrorCode::BadState};

    Volume& v = g_volumes[slot_idx];
    ByteZero(&v, sizeof(v));
    v.block_handle = block_handle;
    v.block_generation = generation;
    // Field-by-field copy between the Rust struct and the C++
    // Volume so layout drift can't silently break callers.
    v.bytes_per_sector = bs.bytes_per_sector;
    v.sectors_per_cluster = bs.sectors_per_cluster;
    v.total_sectors = bs.total_sectors;
    v.mft_lcn = bs.mft_lcn;
    v.mft_mirror_lcn = bs.mft_mirror_lcn;
    v.clusters_per_mft_record = bs.clusters_per_mft_record;
    v.mft_record_size = mft_rec_size;
    v.clusters_per_index_block = bs.clusters_per_index_block;
    v.index_block_size = duetos_ntfs_decode_mft_record_size(v.clusters_per_index_block, bytes_per_cluster);
    v.volume_serial = bs.volume_serial;

    const bool owned = (v.volume_serial == kDuetOsVolumeSerial);
    const bool dev_writable = drivers::storage::BlockDeviceIsWritable(block_handle);
    v.read_only = !(owned && dev_writable);

    arch::SerialWrite("[ntfs] probe OK handle=");
    arch::SerialWriteHex(block_handle);
    arch::SerialWrite(" bps=");
    arch::SerialWriteHex(v.bytes_per_sector);
    arch::SerialWrite(" spc=");
    arch::SerialWriteHex(v.sectors_per_cluster);
    arch::SerialWrite(" mft_lcn=");
    arch::SerialWriteHex(v.mft_lcn);
    arch::SerialWrite(" mft_record_size=");
    arch::SerialWriteHex(v.mft_record_size);
    arch::SerialWrite(v.read_only ? " [READ-ONLY]\n" : " [DUETOS-RW]\n");

    WalkSystemRecords(v);

    // Ownership-gated write registration: register the partition with the
    // block-layer owned-write chokepoint ONLY for DuetOS-owned writable
    // NTFS volumes. Foreign NTFS volumes remain strictly read-only.
    if (!v.read_only)
    {
        (void)drivers::storage::BlockOwnedRegionAddForGeneration(
            block_handle, generation, 0, drivers::storage::BlockDeviceSectorCount(block_handle), "ntfs-owned");
    }

    if (!reusing_slot)
        g_volume_count++;
    return slot_idx;
}

u32 NtfsVolumeCount()
{
    return g_volume_count;
}

const Volume* NtfsVolumeByIndex(u32 index)
{
    if (index >= g_volume_count)
        return nullptr;
    return &g_volumes[index];
}

const Volume* NtfsVolumeByHandle(u32 block_handle)
{
    for (u32 i = 0; i < g_volume_count; ++i)
    {
        if (g_volumes[i].block_handle == block_handle)
            return &g_volumes[i];
    }
    return nullptr;
}

Volume* NtfsVolumeByHandleMutable(u32 block_handle)
{
    NtfsGuard guard;
    for (u32 i = 0; i < g_volume_count; ++i)
    {
        if (g_volumes[i].block_handle == block_handle)
            return &g_volumes[i];
    }
    return nullptr;
}

void NtfsScanAll()
{
    KLOG_TRACE_SCOPE("fs/ntfs", "NtfsScanAll");
    const u32 n = drivers::storage::BlockDeviceCount();
    for (u32 i = 0; i < n; ++i)
    {
        auto r = NtfsProbe(i);
        if (!r && r.error() != ::duetos::core::ErrorCode::NotFound)
        {
            arch::SerialWrite("[ntfs] handle=");
            arch::SerialWriteHex(i);
            arch::SerialWrite(" probe error=");
            arch::SerialWrite(::duetos::core::ErrorCodeName(r.error()));
            arch::SerialWrite("\n");
        }
    }
    core::LogWithValue(core::LogLevel::Info, "fs/ntfs", "NTFS volumes found", g_volume_count);
}

void NtfsResetRegistry()
{
    NtfsGuard guard;
    g_volume_count = 0;
    ByteZero(g_volumes, sizeof(g_volumes));
}

// ---------------------------------------------------------------------------
// Read path: MFT record read + USA fixup, attribute walk, $DATA resolve,
// $I30 directory-index walk ($INDEX_ROOT + $INDEX_ALLOCATION INDX blocks),
// file read. The byte-level magic / span sanity and the mapping-pairs
// (runlist) decode live in the Rust ntfs_rust crate; the attribute-list walk,
// the on-disk USA fixup (shared by FILE records and INDX blocks), and the
// INDX block I/O are done here in C++ because they dispatch real block reads
// against scratch and the crate's FFI surface stops at $FILE_NAME / runlist
// entries.
// ---------------------------------------------------------------------------

namespace
{

// Root directory's well-known MFT record number.
constexpr u64 kRootDirRecordNum = kMftRecordRoot;

// Decode the resident $FILE_NAME UTF-16 name into the caller's ASCII
// buffer. Mirrors the file-scope DecodeFileName but takes the raw
// value pointer (used by the $INDEX_ROOT entry walk).
void DecodeUtf16Name(const u8* utf16, u32 units, char* out, u32 out_cap)
{
    u32 w = 0;
    for (u32 u = 0; u < units && w + 1 < out_cap; ++u)
    {
        const u16 cp = LoadLe16(utf16 + u * 2);
        const char c = duetos::util::Utf16CpToSafeAscii(u32(cp));
        if (c == '\0')
            break;
        out[w++] = c;
    }
    out[w] = '\0';
}

// Compare an ASCII query `target` against a UTF-16LE `$FILE_NAME`
// entry using NTFS `$UpCase` collation order (ASCII case-folding).
// Returns <0 if target < entry, 0 if case-folded equal, >0 if target > entry.
i32 CompareNtfsNameCollation(const char* target, const u8* utf16, u32 units)
{
    u32 i = 0;
    while (target[i] != '\0' && i < units)
    {
        const u16 tc = FoldAsciiUpper(u16(u8(target[i])));
        const u16 ec = FoldAsciiUpper(LoadLe16(utf16 + i * 2));
        if (tc != ec)
            return (tc < ec) ? -1 : 1;
        ++i;
    }
    if (target[i] == '\0' && i == units)
        return 0;
    return (target[i] == '\0') ? -1 : 1;
}

bool StrEq(const char* a, const char* b)
{
    u32 i = 0;
    while (a[i] != '\0' && b[i] != '\0')
    {
        if (a[i] != b[i])
            return false;
        ++i;
    }
    return a[i] == b[i];
}

// Shared attribute-list walk for FindAttribute / FindIndexAttribute.
// Returns the byte offset of the first matching attribute header, or
// 0 if absent / malformed (offset 0 is never a valid attribute start
// — the record header occupies it). `match_i30` additionally accepts
// attributes named "$I30" (the directory-index stream name real
// volumes put on $INDEX_ROOT / $INDEX_ALLOCATION / $BITMAP).
u32 FindAttributeImpl(const u8* rec, u32 rec_size, u32 want_type, bool match_i30)
{
    static constexpr char kI30[] = "$I30";
    if (rec_size < 0x18)
        return 0;
    const u16 first = LoadLe16(rec + 0x14);
    if (first < 0x18 || first >= rec_size)
        return 0;
    u32 off = first;
    while (off + 8 <= rec_size)
    {
        const u32 ty = LoadLe32(rec + off);
        if (ty == kAttrTypeEnd)
            return 0;
        const u32 len = LoadLe32(rec + off + 4);
        if (len < kMinAttributeBytes || u64(off) + len > rec_size)
            return 0;
        // name_length @ +9 (u8); 0 ⇒ unnamed. name_offset @ +0x0A
        // (u16) locates the UTF-16 name within the attribute.
        const u8 name_len = rec[off + 9];
        if (ty == want_type)
        {
            if (name_len == 0)
                return off;
            if (match_i30 && name_len == 4)
            {
                const u16 name_off = LoadLe16(rec + off + 0x0A);
                if (u64(name_off) + 8 <= len && u64(off) + name_off + 8 <= rec_size)
                {
                    bool is_i30 = true;
                    for (u32 i = 0; i < 4; ++i)
                    {
                        if (LoadLe16(rec + off + name_off + i * 2) != u16(u8(kI30[i])))
                            is_i30 = false;
                    }
                    if (is_i30)
                        return off;
                }
            }
        }
        off += len;
    }
    return 0;
}

} // namespace

namespace internal
{

// Apply the NTFS update-sequence-array fixup to a record read into
// `rec` (length `rec_size`). The USA replaces the last 2 bytes of
// every `bytes_per_sector`-sized chunk with a check value; the real
// bytes live in the USA at `usa_off`. Returns false on an
// inconsistent check value (torn write / corruption). Shared by FILE
// (MFT) records and INDX index blocks — both carry the identical
// usa_offset / usa_count header words.
bool ApplyUsaFixup(u8* rec, u32 rec_size, u32 bytes_per_sector)
{
    if (rec_size < 0x18 || !IsPowerOfTwoU32(bytes_per_sector) || bytes_per_sector < 256)
        return false;
    // Record header: usa_offset @ 4 (u16), usa_count @ 6 (u16).
    // usa_count includes the leading update-sequence-number word, so
    // there are (usa_count - 1) protected sectors.
    const u16 usa_off = LoadLe16(rec + 4);
    const u16 usa_count = LoadLe16(rec + 6);
    if (usa_off < 0x08 || usa_count < 2)
        return false;
    const u32 sectors = u32(usa_count) - 1;
    // The protected region must exactly cover the record.
    if (u64(sectors) * bytes_per_sector != rec_size)
        return false;
    const u64 usa_end = u64(usa_off) + u64(usa_count) * 2;
    // USA must lie within sector 0 before its fixup tail word.
    if (usa_end > rec_size || usa_end > bytes_per_sector - 2)
        return false;
    const u16 usn = LoadLe16(rec + usa_off);
    for (u32 s = 0; s < sectors; ++s)
    {
        const u32 tail = (s + 1) * bytes_per_sector - 2; // last word of sector s
        if (LoadLe16(rec + tail) != usn)
            return false; // torn write — the check word didn't match the USN
        const u32 usa_entry = u32(usa_off) + 2 * (s + 1);
        rec[tail] = rec[usa_entry];
        rec[tail + 1] = rec[usa_entry + 1];
    }
    return true;
}

// Find the first unnamed attribute of type `want_type` (the main
// $DATA stream is always unnamed).
u32 FindAttribute(const u8* rec, u32 rec_size, u32 want_type)
{
    return FindAttributeImpl(rec, rec_size, want_type, /*match_i30=*/false);
}

// Find the first directory-index attribute of `want_type`: named
// "$I30" on real volumes; unnamed also accepted (legacy synthetic
// images).
u32 FindIndexAttribute(const u8* rec, u32 rec_size, u32 want_type)
{
    return FindAttributeImpl(rec, rec_size, want_type, /*match_i30=*/true);
}

} // namespace internal

namespace
{

// ---------------------------------------------------------------------------
// $I30 directory-index walk: the resident $INDEX_ROOT slice plus the
// non-resident $INDEX_ALLOCATION INDX blocks (B-tree VCN descent for
// NtfsFindInDir; $BITMAP-gated enumeration for NtfsEnumerateDir).
// ---------------------------------------------------------------------------

// Visitor for one decoded $I30 index entry. Return true to stop the
// walk early (e.g. on a name match); false to keep walking.
using IndexEntryVisitor = bool (*)(void* ctx, const DirEntry& entry);

// Walk the INDEX_ENTRY list spanning [entry, list_end) inside `buf`
// (a fixed-up MFT record or INDX block of `buf_size` bytes), invoking
// `visit` per real entry. Returns true if the visitor stopped the
// walk. Shared by the resident $INDEX_ROOT slice and the INDX-block
// walk — the on-disk INDEX_ENTRY layout is identical in both:
//   +0x00 mft_reference (u64; low 48 bits = record number)
//   +0x08 entry_length  (u16)
//   +0x0A key_length    (u16)  ($FILE_NAME size)
//   +0x0C flags         (u16)  0x01 = has sub-node VCN, 0x02 = last
//   +0x10 key ($FILE_NAME: file-attrs @ +0x38, name_length(u8) @
//         +0x40, UTF-16 name @ +0x42)
bool WalkEntryList(const u8* buf, u32 buf_size, u32 entry, u32 list_end, IndexEntryVisitor visit, void* ctx)
{
    if (list_end > buf_size)
        return false;
    while (entry + 0x10 <= list_end)
    {
        const u16 entry_len = LoadLe16(buf + entry + 0x08);
        const u16 key_len = LoadLe16(buf + entry + 0x0A);
        const u16 flags = LoadLe16(buf + entry + 0x0C);
        if (entry_len < 0x10 || u64(entry) + entry_len > list_end)
            break;
        if ((flags & kIndexEntryLast) != 0) // last entry — carries no key
            break;
        if (key_len < 0x42 || 0x10u + u32(key_len) > u32(entry_len))
            break;
        const u32 key = entry + 0x10;
        const u8 name_len = buf[key + 0x40];
        if (0x42u + u32(name_len) * 2u > u32(key_len))
            break;
        DirEntry de{};
        de.mft_reference = LoadLe64(buf + entry) & 0x0000FFFFFFFFFFFFull;
        de.sequence = static_cast<u16>(LoadLe64(buf + entry) >> 48);
        de.is_directory = (LoadLe32(buf + key + 0x38) & 0x10000000u) != 0; // FILE_ATTR_DIRECTORY (index flag)
        DecodeUtf16Name(buf + key + 0x42, name_len, de.name, sizeof(de.name));
        if (visit(ctx, de))
            return true;
        entry += entry_len;
    }
    return false;
}

} // namespace

namespace internal
{

// Decode any non-resident attribute's mapping-pairs runlist into
// `out_runs[0..max_runs)`. Preserves sparse runs (`lcn = kSparseLcn`)
// without altering `prev_lcn` per the NTFS mapping-pairs spec.
::duetos::core::Result<void> DecodeRunlist(const u8* rec, u32 rec_size, u32 attr, u32 bytes_per_cluster,
                                           DataRun* out_runs, u32 max_runs, u32* out_run_count, u64* out_total_bytes)
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    *out_run_count = 0;
    *out_total_bytes = 0;
    if (bytes_per_cluster == 0 || attr + 0x40 > rec_size)
        return Err{ErrorCode::Corrupt};
    const u32 attr_len = LoadLe32(rec + attr + 4);
    if (attr_len < 0x40 || u64(attr) + attr_len > rec_size)
        return Err{ErrorCode::Corrupt};
    if (rec[attr + 8] != 1) // must be non-resident
        return Err{ErrorCode::Corrupt};
    const u16 attr_flags = LoadLe16(rec + attr + 0x0C);
    if ((attr_flags & kAttrFlagUnsupportedMask) != 0)
        return Err{ErrorCode::Corrupt}; // compressed or encrypted stream
    const u16 mp_off = LoadLe16(rec + attr + 0x20);
    if (mp_off < 0x40 || mp_off >= attr_len)
        return Err{ErrorCode::Corrupt};

    u32 pos = attr + mp_off;
    const u32 end = attr + attr_len;
    u64 prev_lcn = 0;
    u32 count = 0;
    u64 total_bytes = 0;
    while (pos < end)
    {
        DuetosNtfsRunlistEntry e{};
        if (!duetos_ntfs_parse_runlist_entry(rec + pos, end - pos, prev_lcn, &e))
            return Err{ErrorCode::Corrupt};
        if (e.ok == 0)
            break; // end-of-runlist terminator
        if (e.bytes_consumed == 0 || e.bytes_consumed > end - pos || e.length_clusters == 0)
            return Err{ErrorCode::Corrupt};
        if (count >= max_runs)
            return Err{ErrorCode::Corrupt};
        u64 run_bytes = 0;
        u64 next_total = 0;
        if (MulOverflowU64(e.length_clusters, bytes_per_cluster, &run_bytes) ||
            AddOverflowU64(total_bytes, run_bytes, &next_total))
            return Err{ErrorCode::Corrupt};
        out_runs[count].lcn = (e.is_sparse != 0) ? kSparseLcn : e.lcn;
        out_runs[count].clusters = e.length_clusters;
        ++count;
        total_bytes = next_total;
        if (e.is_sparse == 0)
            prev_lcn = e.lcn;
        pos += e.bytes_consumed;
    }
    if (count == 0)
        return Err{ErrorCode::Corrupt};
    *out_run_count = count;
    *out_total_bytes = total_bytes;
    return {};
}

// Read `len` bytes starting at stream byte offset `stream_off` from
// `runs[0..run_count)` into `dst`, seamlessly handling multi-run
// boundaries (including blocks that straddle two runs) and sparse runs.
// When `allow_sparse` is false (e.g. INDX blocks), hitting a sparse
// run fails with Corrupt; when true ($DATA / $BITMAP), sparse ranges
// zero-fill. Uses `g_data_scratch` as a bounded streaming window so
// arbitrary offsets and lengths never overflow static scratch.
::duetos::core::Result<void> ReadRunStreamBytes(const Volume& v, const DataRun* runs, u32 run_count, u64 stream_off,
                                                u64 len, u8* dst, bool allow_sparse)
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (len == 0)
        return {};
    if (dst == nullptr)
        return Err{ErrorCode::InvalidArgument};
    const u32 dev_sector_size = drivers::storage::BlockDeviceSectorSize(v.block_handle);
    if (!ValidateNtfsSectorGeometry(v.bytes_per_sector, dev_sector_size, v.sectors_per_cluster,
                                    static_cast<u32>(sizeof(g_data_scratch))))
        return Err{ErrorCode::InvalidArgument};
    const u32 bps = v.bytes_per_sector;
    const u32 bytes_per_cluster = u32(bps) * u32(v.sectors_per_cluster);
    if (bytes_per_cluster == 0)
        return Err{ErrorCode::InvalidArgument};

    u64 stream_end = 0;
    if (AddOverflowU64(stream_off, len, &stream_end))
        return Err{ErrorCode::InvalidArgument};

    const u32 max_window_sectors = u32(sizeof(g_data_scratch) / bps);
    u64 produced = 0;
    u64 run_start = 0;

    for (u32 r = 0; r < run_count && produced < len; ++r)
    {
        u64 run_bytes = 0;
        u64 run_end = 0;
        if (MulOverflowU64(runs[r].clusters, bytes_per_cluster, &run_bytes) ||
            AddOverflowU64(run_start, run_bytes, &run_end))
            return Err{ErrorCode::Corrupt};

        const u64 cur_pos = stream_off + produced;
        if (cur_pos >= run_end)
        {
            run_start = run_end;
            continue;
        }
        u64 take = run_end - cur_pos;
        if (take > len - produced)
            take = len - produced;

        if (runs[r].lcn == kSparseLcn)
        {
            if (!allow_sparse)
                return Err{ErrorCode::Corrupt};
            for (u64 i = 0; i < take; ++i)
                dst[produced + i] = 0;
            produced += take;
            run_start = run_end;
            continue;
        }

        u64 run_base_lba = 0;
        if (MulOverflowU64(runs[r].lcn, v.sectors_per_cluster, &run_base_lba))
            return Err{ErrorCode::Corrupt};

        u64 run_cursor = cur_pos - run_start;
        u64 left = take;
        while (left > 0)
        {
            const u64 sector_idx = run_cursor / bps;
            const u32 in_sector = u32(run_cursor % bps);
            u64 need_sectors = 0;
            if (!ComputeRunReadChunkSectors(in_sector, left, bps, max_window_sectors, &need_sectors))
                return Err{ErrorCode::Corrupt};

            u64 lba = 0;
            u64 lba_end = 0;
            if (AddOverflowU64(run_base_lba, sector_idx, &lba) || AddOverflowU64(lba, need_sectors, &lba_end))
                return Err{ErrorCode::Corrupt};
            if (v.total_sectors != 0 && lba_end > v.total_sectors)
                return Err{ErrorCode::IoError};

            if (VolRead(v, lba, u32(need_sectors), g_data_scratch) < 0)
                return Err{ErrorCode::IoError};

            u64 avail = need_sectors * bps - in_sector;
            if (avail > left)
                avail = left;
            for (u64 i = 0; i < avail; ++i)
                dst[produced + i] = g_data_scratch[in_sector + i];
            produced += avail;
            run_cursor += avail;
            left -= avail;
        }
        run_start = run_end;
    }

    if (produced < len)
        return Err{ErrorCode::IoError};
    return {};
}

} // namespace internal

namespace
{

// Load the directory's `$BITMAP` ($I30) attribute into `out_bitmap`
// / `out_len`. Supports both resident bitmaps (pointing straight into
// `rec`) and non-resident bitmaps (decoded via `DecodeRunlist` into
// `g_bitmap_scratch`, capped at `kMaxIndexBitmapBytes`).
void LoadIndexBitmap(const Volume& v, const u8* rec, u32 rec_size, u32 bytes_per_cluster, const u8** out_bitmap,
                     u32* out_len)
{
    *out_bitmap = nullptr;
    *out_len = 0;
    const u32 bm_off = FindIndexAttribute(rec, rec_size, kAttrTypeBitmap);
    if (bm_off == 0)
        return;
    const u32 bm_attr_len = LoadLe32(rec + bm_off + 4);
    if (u64(bm_off) + bm_attr_len > rec_size)
        return;
    if (rec[bm_off + 8] == 0)
    {
        if (bm_attr_len < 0x18)
            return;
        const u32 bm_len = LoadLe32(rec + bm_off + 0x10);
        const u16 bm_val = LoadLe16(rec + bm_off + 0x14);
        if (bm_val >= 0x18 && u64(bm_val) + bm_len <= bm_attr_len && u64(bm_off) + bm_val + bm_len <= rec_size)
        {
            *out_bitmap = rec + bm_off + bm_val;
            *out_len = bm_len;
        }
        return;
    }
    if (rec[bm_off + 8] == 1 && bm_attr_len >= 0x40)
    {
        const u64 data_size = LoadLe64(rec + bm_off + 0x30);
        const u64 init_size = LoadLe64(rec + bm_off + 0x38);
        const u64 bm_size = (data_size != 0) ? data_size : init_size;
        if (bm_size == 0)
            return;
        u64 load_len = bm_size;
        if (load_len > kMaxIndexBitmapBytes)
            load_len = kMaxIndexBitmapBytes;
        ByteZero(&g_bitmap_stream, sizeof(g_bitmap_stream));
        if (!DecodeRunlist(rec, rec_size, bm_off, bytes_per_cluster, g_bitmap_stream.runs, kMaxIndexRuns,
                           &g_bitmap_stream.run_count, &g_bitmap_stream.total_bytes))
            return;
        if (load_len > g_bitmap_stream.total_bytes)
            load_len = g_bitmap_stream.total_bytes;
        if (load_len == 0)
            return;
        if (!ReadRunStreamBytes(v, g_bitmap_stream.runs, g_bitmap_stream.run_count, 0, load_len, g_bitmap_scratch,
                                /*allow_sparse=*/true))
            return;
        *out_bitmap = g_bitmap_scratch;
        *out_len = u32(load_len);
    }
}

inline bool BitmapBlockInUse(const u8* bitmap, u32 bitmap_len, u64 block_idx)
{
    if (bitmap == nullptr)
        return true;
    const u64 byte_idx = block_idx / 8;
    if (byte_idx >= bitmap_len)
        return false;
    return (bitmap[byte_idx] & (1u << (block_idx % 8))) != 0;
}

// Read and validate one INDX block at stream byte offset `block_byte_off`
// into `g_indx_scratch`, returning its validated `[b_entry, b_list_end)`
// span. When `check_vcn` is true, verifies the INDX block's self-VCN
// header word at +0x10 matches `expected_vcn`.
::duetos::core::Result<void> ReadAndValidateIndxBlock(const Volume& v, const IndexStream& stream, u32 block_size,
                                                      u64 block_byte_off, bool check_vcn, u64 expected_vcn,
                                                      u32* out_entry, u32* out_list_end)
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    RESULT_TRY(ReadRunStreamBytes(v, stream.runs, stream.run_count, block_byte_off, block_size, g_indx_scratch,
                                  /*allow_sparse=*/false));
    if (LoadLe32(g_indx_scratch) != kIndxRecordMagic)
        return Err{ErrorCode::Corrupt};
    if (!ApplyUsaFixup(g_indx_scratch, block_size, v.bytes_per_sector))
        return Err{ErrorCode::Corrupt};
    if (check_vcn && LoadLe64(g_indx_scratch + 0x10) != expected_vcn)
        return Err{ErrorCode::Corrupt};
    constexpr u32 kIhdr = 0x18;
    if (block_size < kIhdr + 0x10)
        return Err{ErrorCode::Corrupt};
    const u32 b_entries_off = LoadLe32(g_indx_scratch + kIhdr + 0x00);
    const u32 b_index_used = LoadLe32(g_indx_scratch + kIhdr + 0x04);
    u64 b_entry64 = 0;
    u64 b_list_end64 = 0;
    if (AddOverflowU64(kIhdr, b_entries_off, &b_entry64) || AddOverflowU64(kIhdr, b_index_used, &b_list_end64))
        return Err{ErrorCode::Corrupt};
    if (b_list_end64 > block_size || b_entry64 < kIhdr || b_entry64 > b_list_end64)
        return Err{ErrorCode::Corrupt};
    *out_entry = u32(b_entry64);
    *out_list_end = u32(b_list_end64);
    return {};
}

// Decoded directory index setup shared by WalkDirIndex and
// FindInDirIndex (points into `g_rec_scratch` and `g_index_stream`).
struct DirIndexContext
{
    u32 rec_size;
    u32 root_entry;
    u32 root_list_end;
    bool has_alloc;
    u32 block_size;
    u32 vcn_unit_bytes;
    const u8* bitmap;
    u32 bitmap_len;
};

::duetos::core::Result<void> OpenDirIndex(const Volume& v, u64 dir_record_num, u32 expected_sequence,
                                          DirIndexContext* out)
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    ByteZero(out, sizeof(*out));
    RESULT_TRY(NtfsReadMftRecord(v, dir_record_num, g_rec_scratch));
    if (!RecordIsLive(v, g_rec_scratch, dir_record_num, expected_sequence))
        return Err{ErrorCode::NotFound};
    const u32 rec_size = v.mft_record_size;
    const u32 ir_off = FindIndexAttribute(g_rec_scratch, rec_size, kAttrTypeIndexRoot);
    if (ir_off == 0)
        return Err{ErrorCode::NotFound};
    const u32 ir_attr_len = LoadLe32(g_rec_scratch + ir_off + 4);
    // $INDEX_ROOT must be resident (it always is by definition).
    if (g_rec_scratch[ir_off + 8] != 0 || ir_attr_len < 0x18 || u64(ir_off) + ir_attr_len > rec_size)
        return Err{ErrorCode::Corrupt};
    const u32 val_len = LoadLe32(g_rec_scratch + ir_off + 0x10);
    const u16 val_off = LoadLe16(g_rec_scratch + ir_off + 0x14);
    if (val_off < 0x18 || u64(val_off) + val_len > ir_attr_len || val_len < 0x20)
        return Err{ErrorCode::Corrupt};
    const u32 value = ir_off + val_off;
    if (u64(value) + val_len > rec_size)
        return Err{ErrorCode::Corrupt};

    // INDEX_ROOT layout:
    //   +0x00 attribute type indexed   +0x08 index_block_size (u32)
    //   +0x10 INDEX_HEADER { entries_offset(u32) @ +0, total_size(u32) @ +4 }
    const u32 hdr = value + 0x10;
    const u32 val_end = value + val_len;
    if (u64(hdr) + 0x10 > val_end)
        return Err{ErrorCode::Corrupt};
    const u32 entries_off = LoadLe32(g_rec_scratch + hdr + 0x00);
    const u32 index_used = LoadLe32(g_rec_scratch + hdr + 0x04);
    u64 entry64 = 0;
    u64 list_end64 = 0;
    if (AddOverflowU64(hdr, entries_off, &entry64) || AddOverflowU64(hdr, index_used, &list_end64))
        return Err{ErrorCode::Corrupt};
    if (list_end64 > val_end || entry64 < hdr || entry64 > list_end64)
        return Err{ErrorCode::Corrupt};

    out->rec_size = rec_size;
    out->root_entry = u32(entry64);
    out->root_list_end = u32(list_end64);

    const u32 ia_off = FindIndexAttribute(g_rec_scratch, rec_size, kAttrTypeIndexAlloc);
    if (ia_off == 0)
        return {};

    // Large directory: validate index_block_size (bounded power-of-two
    // sector multiple) and decode the $INDEX_ALLOCATION runlist.
    const u32 block_size = LoadLe32(g_rec_scratch + value + 0x08);
    const u32 bps = v.bytes_per_sector;
    if (!IsPowerOfTwoU32(block_size) || block_size < bps || block_size > kMaxIndexBlockSize || (block_size % bps) != 0)
        return Err{ErrorCode::Corrupt};
    const u32 bytes_per_cluster = u32(bps) * u32(v.sectors_per_cluster);
    if (bytes_per_cluster == 0)
        return Err{ErrorCode::Corrupt};

    ByteZero(&g_index_stream, sizeof(g_index_stream));
    RESULT_TRY(DecodeRunlist(g_rec_scratch, rec_size, ia_off, bytes_per_cluster, g_index_stream.runs, kMaxIndexRuns,
                             &g_index_stream.run_count, &g_index_stream.total_bytes));
    LoadIndexBitmap(v, g_rec_scratch, rec_size, bytes_per_cluster, &out->bitmap, &out->bitmap_len);

    out->has_alloc = true;
    out->block_size = block_size;
    // Per NTFS spec, VCN units in $I30 sub-node pointers are clusters when
    // index_block_size >= bytes_per_cluster, and 512-byte sectors otherwise.
    out->vcn_unit_bytes = (block_size >= bytes_per_cluster) ? bytes_per_cluster : 512u;
    return {};
}

// Search one $I30 node's entry list for `target_name` using NTFS
// collation order. Sets `found_match` if an exact name hit occurred;
// otherwise sets `have_subnode` + `subnode_vcn` if the B-tree routes
// `target_name` into a child INDX node. Also records `saw_real_key`
// so the caller can distinguish a real B-tree from a flat synthetic
// directory whose root carries only a bare sentinel sub-node pointer.
void SearchIndexNodeForName(const u8* buf, u32 buf_size, u32 entry, u32 list_end, const char* target_name,
                            DirEntry* out_match, bool* found_match, bool* have_subnode, u64* subnode_vcn,
                            bool* saw_real_key)
{
    *found_match = false;
    *have_subnode = false;
    *subnode_vcn = 0;
    *saw_real_key = false;
    if (list_end > buf_size)
        return;

    bool have_deferred_subnode = false;
    u64 deferred_subnode_vcn = 0;

    while (entry + 0x10 <= list_end)
    {
        const u16 entry_len = LoadLe16(buf + entry + 0x08);
        const u16 key_len = LoadLe16(buf + entry + 0x0A);
        const u16 flags = LoadLe16(buf + entry + 0x0C);
        if (entry_len < 0x10 || u64(entry) + entry_len > list_end)
            return;

        const bool has_sub = (flags & kIndexEntryHasSubNode) != 0 && entry_len >= 0x18;
        const u64 child_vcn = has_sub ? LoadLe64(buf + entry + entry_len - 8) : 0;

        if ((flags & kIndexEntryLast) != 0)
        {
            if (have_deferred_subnode)
            {
                *have_subnode = true;
                *subnode_vcn = deferred_subnode_vcn;
            }
            else if (has_sub)
            {
                *have_subnode = true;
                *subnode_vcn = child_vcn;
            }
            return;
        }

        const u32 min_entry = 0x10u + u32(key_len) + (has_sub ? 8u : 0u);
        if (key_len < 0x42 || min_entry > u32(entry_len))
            return;
        const u32 key = entry + 0x10;
        const u8 name_len = buf[key + 0x40];
        if (0x42u + u32(name_len) * 2u > u32(key_len))
            return;

        *saw_real_key = true;
        char decoded[sizeof(out_match->name)];
        DecodeUtf16Name(buf + key + 0x42, name_len, decoded, sizeof(decoded));
        // Only treat as exact match if the full on-disk UTF-16 name fit
        // without truncation; prevents a >=128-char name from aliasing a
        // 127-char lookup target.
        if (name_len < sizeof(out_match->name) && StrEq(decoded, target_name))
        {
            out_match->mft_reference = LoadLe64(buf + entry) & 0x0000FFFFFFFFFFFFull;
            out_match->sequence = static_cast<u16>(LoadLe64(buf + entry) >> 48);
            out_match->is_directory = (LoadLe32(buf + key + 0x38) & 0x10000000u) != 0;
            u32 j = 0;
            while (decoded[j] != '\0' && j + 1 < sizeof(out_match->name))
            {
                out_match->name[j] = decoded[j];
                ++j;
            }
            out_match->name[j] = '\0';
            *found_match = true;
            return;
        }

        const i32 cmp = CompareNtfsNameCollation(target_name, buf + key + 0x42, name_len);
        if (cmp < 0)
        {
            if (have_deferred_subnode)
            {
                *have_subnode = true;
                *subnode_vcn = deferred_subnode_vcn;
            }
            else if (has_sub)
            {
                *have_subnode = true;
                *subnode_vcn = child_vcn;
            }
            return;
        }
        if (cmp == 0 && has_sub && !have_deferred_subnode)
        {
            // Case-folded tie with a different-case entry: keep scanning
            // sibling entries at this level first, then descend if needed.
            have_deferred_subnode = true;
            deferred_subnode_vcn = child_vcn;
        }

        entry += entry_len;
    }
}

// Walk every $I30 entry of the directory at `dir_record_num`: the
// resident $INDEX_ROOT slice first, then every in-use INDX block of
// the non-resident $INDEX_ALLOCATION attribute (USA fixup per block;
// resident or non-resident $BITMAP gates which blocks are read).
// Stops early when the visitor returns true.
//   NOTE: non-reentrant (g_rec_scratch / g_indx_scratch / g_index_stream);
//   the visitor must not call back into the NTFS driver.
::duetos::core::Result<void> WalkDirIndex(const Volume& v, u64 dir_record_num, u32 expected_sequence,
                                          IndexEntryVisitor visit, void* ctx)
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    DirIndexContext dctx{};
    RESULT_TRY(OpenDirIndex(v, dir_record_num, expected_sequence, &dctx));

    if (WalkEntryList(g_rec_scratch, dctx.rec_size, dctx.root_entry, dctx.root_list_end, visit, ctx))
        return {};

    if (!dctx.has_alloc)
        return {};

    u64 total_blocks64 = g_index_stream.total_bytes / dctx.block_size;
    if (total_blocks64 > kMaxIndexBlocks)
        total_blocks64 = kMaxIndexBlocks; // scan cap against corrupt / hostile runlists
    const u32 total_blocks = u32(total_blocks64);

    for (u32 b = 0; b < total_blocks; ++b)
    {
        if (!BitmapBlockInUse(dctx.bitmap, dctx.bitmap_len, b))
            continue;
        u64 block_off = 0;
        if (MulOverflowU64(u64(b), dctx.block_size, &block_off))
            return Err{ErrorCode::Corrupt};
        u32 b_entry = 0;
        u32 b_list_end = 0;
        auto br = ReadAndValidateIndxBlock(v, g_index_stream, dctx.block_size, block_off, /*check_vcn=*/false, 0,
                                           &b_entry, &b_list_end);
        if (!br)
        {
            if (br.error() == ErrorCode::IoError)
                return br;
            if (dctx.bitmap != nullptr)
                return Err{ErrorCode::Corrupt};
            continue;
        }
        if (WalkEntryList(g_indx_scratch, dctx.block_size, b_entry, b_list_end, visit, ctx))
            return {};
    }
    return {};
}

// Visitor contexts for the public enumerate / find wrappers.
struct EnumerateCtx
{
    DirEntry* out;
    u32 cap;
    u32 count;
};

bool EnumerateVisitor(void* p, const DirEntry& e)
{
    auto* c = static_cast<EnumerateCtx*>(p);
    c->out[c->count++] = e;
    return c->count >= c->cap; // stop once the caller's array is full
}

struct FindCtx
{
    const char* name;
    DirEntry* out;
    bool found;
};

bool FindVisitor(void* p, const DirEntry& e)
{
    auto* c = static_cast<FindCtx*>(p);
    if (!StrEq(e.name, c->name))
        return false;
    *c->out = e;
    c->found = true;
    return true;
}

} // namespace

::duetos::core::Result<void> NtfsReadMftRecord(const Volume& v, u64 record_num, u8* out)
{
    NtfsGuard guard;
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (out == nullptr)
        return Err{ErrorCode::InvalidArgument};
    if (v.mft_record_size == 0 || v.mft_record_size > kMaxMftRecordSize)
        return Err{ErrorCode::InvalidArgument};
    const u32 dev_sector_size = drivers::storage::BlockDeviceSectorSize(v.block_handle);
    if (!ValidateNtfsSectorGeometry(v.bytes_per_sector, dev_sector_size, v.sectors_per_cluster, kMaxMftRecordSize))
        return Err{ErrorCode::InvalidArgument};
    const u32 bps = v.bytes_per_sector;
    if ((v.mft_record_size % bps) != 0)
        return Err{ErrorCode::InvalidArgument};
    const u32 sectors_per_record = v.mft_record_size / bps;
    if (sectors_per_record == 0)
        return Err{ErrorCode::InvalidArgument};

    if (record_num > 0 && v.mft_data.valid && !v.mft_data.resident && v.mft_data.run_count > 0 &&
        (v.mft_data.run_count > 1 || v.mft_data.first_lcn != v.mft_lcn))
    {
        u64 byte_off = 0;
        u64 byte_end = 0;
        if (MulOverflowU64(record_num, v.mft_record_size, &byte_off) ||
            AddOverflowU64(byte_off, v.mft_record_size, &byte_end))
            return Err{ErrorCode::InvalidArgument};
        if (byte_end > v.mft_data.size_bytes)
            return Err{ErrorCode::NotFound};
        RESULT_TRY(ReadRunStreamBytes(v, v.mft_data.runs, v.mft_data.run_count, byte_off, v.mft_record_size,
                                      g_mft_scratch, /*allow_sparse=*/false));
    }
    else
    {
        u64 mft_start_lba = 0;
        u64 rec_off_sectors = 0;
        u64 rec_lba = 0;
        u64 rec_end_lba = 0;
        if (MulOverflowU64(v.mft_lcn, v.sectors_per_cluster, &mft_start_lba) ||
            MulOverflowU64(record_num, sectors_per_record, &rec_off_sectors) ||
            AddOverflowU64(mft_start_lba, rec_off_sectors, &rec_lba) ||
            AddOverflowU64(rec_lba, sectors_per_record, &rec_end_lba))
            return Err{ErrorCode::InvalidArgument};
        if (v.total_sectors != 0 && rec_end_lba > v.total_sectors)
            return Err{ErrorCode::IoError};
        if (VolRead(v, rec_lba, sectors_per_record, g_mft_scratch) < 0)
            return Err{ErrorCode::IoError};
    }

    // "FILE" signature check before fixup touches sector tails.
    if (LoadLe32(g_mft_scratch) != kFileRecordMagic)
        return Err{ErrorCode::Corrupt};
    if (!ApplyUsaFixup(g_mft_scratch, v.mft_record_size, bps))
        return Err{ErrorCode::Corrupt};
    if (out != g_mft_scratch)
        ByteCopy(out, g_mft_scratch, v.mft_record_size);
    return {};
}

::duetos::core::Result<void> NtfsResolveData(const Volume& v, const u8* rec, DataLocation* out)
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (rec == nullptr || out == nullptr)
        return Err{ErrorCode::InvalidArgument};
    ByteZero(out, sizeof(*out));
    const u32 rec_size = v.mft_record_size;
    if (rec_size < 0x18 || rec_size > kMaxMftRecordSize)
        return Err{ErrorCode::InvalidArgument};
    const u32 off = FindAttribute(rec, rec_size, kAttrTypeData);
    if (off == 0)
        return Err{ErrorCode::NotFound};

    const u32 attr_len = LoadLe32(rec + off + 4);
    if (u64(off) + attr_len > rec_size)
        return Err{ErrorCode::Corrupt};
    const u16 attr_flags = LoadLe16(rec + off + 0x0C);
    if ((attr_flags & kAttrFlagUnsupportedMask) != 0)
        return Err{ErrorCode::Corrupt}; // compressed or encrypted $DATA
    const u8 non_resident = rec[off + 8];
    if (non_resident == 0)
    {
        if (attr_len < 0x18)
            return Err{ErrorCode::Corrupt};
        // Resident value: length @ +0x10 (u32), offset @ +0x14 (u16).
        const u32 val_len = LoadLe32(rec + off + 0x10);
        const u16 val_off = LoadLe16(rec + off + 0x14);
        if (val_off < 0x18 || u64(val_off) + val_len > attr_len || u64(off) + val_off + val_len > rec_size)
            return Err{ErrorCode::Corrupt};
        out->valid = true;
        out->resident = true;
        out->size_bytes = val_len;
        out->initialized_size = val_len;
        out->resident_offset = off + val_off;
        return {};
    }
    if (non_resident != 1 || attr_len < 0x40)
        return Err{ErrorCode::Corrupt};

    // Non-resident value: allocated @ +0x28, real (data) size @ +0x30,
    // initialised size @ +0x38. Decode ALL runs (including sparse runs)
    // up to kMaxDataRuns.
    const u32 bytes_per_cluster = u32(v.bytes_per_sector) * u32(v.sectors_per_cluster);
    if (bytes_per_cluster == 0)
        return Err{ErrorCode::InvalidArgument};
    const u64 data_size = LoadLe64(rec + off + 0x30);
    const u64 init_size = LoadLe64(rec + off + 0x38);
    const u64 effective_init = (init_size < data_size) ? init_size : data_size;

    u32 run_count = 0;
    u64 total_run_bytes = 0;
    RESULT_TRY(
        DecodeRunlist(rec, rec_size, off, bytes_per_cluster, out->runs, kMaxDataRuns, &run_count, &total_run_bytes));

    out->valid = true;
    out->resident = false;
    out->size_bytes = data_size;
    out->initialized_size = effective_init;
    out->run_count = run_count;
    out->first_lcn = (out->runs[0].lcn == kSparseLcn) ? 0 : out->runs[0].lcn;
    out->run_clusters = out->runs[0].clusters;
    return {};
}

::duetos::core::Result<void> NtfsEnumerateDir(const Volume& v, u64 dir_record_num, DirEntry* out_entries, u32 cap,
                                              u32* out_count, u32 expected_sequence)
{
    NtfsGuard guard;
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (out_entries == nullptr || out_count == nullptr || cap == 0)
        return Err{ErrorCode::InvalidArgument};
    *out_count = 0;
    // NOTE: non-reentrant — WalkDirIndex decodes through module-static
    // scratch. Callers that walk multiple levels must fully consume each
    // level's DirEntry results (value copies) before the next
    // NtfsEnumerateDir / NtfsFindInDir call clobbers the scratch.
    EnumerateCtx ctx{out_entries, cap, 0};
    RESULT_TRY(WalkDirIndex(v, dir_record_num, expected_sequence, &EnumerateVisitor, &ctx));
    *out_count = ctx.count;
    return {};
}

::duetos::core::Result<void> NtfsEnumerateRoot(const Volume& v, DirEntry* out_entries, u32 cap, u32* out_count)
{
    return NtfsEnumerateDir(v, kRootDirRecordNum, out_entries, cap, out_count);
}

::duetos::core::Result<void> NtfsFindInDir(const Volume& v, u64 dir_record_num, const char* name, DirEntry* out,
                                           u32 expected_sequence)
{
    NtfsGuard guard;
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (name == nullptr || out == nullptr)
        return Err{ErrorCode::InvalidArgument};

    DirIndexContext dctx{};
    RESULT_TRY(OpenDirIndex(v, dir_record_num, expected_sequence, &dctx));

    // Phase 1: check $INDEX_ROOT in collation order and capture any
    // B-tree sub-node VCN for descent into $INDEX_ALLOCATION.
    bool found = false;
    bool have_subnode = false;
    u64 subnode_vcn = 0;
    bool root_had_keys = false;
    SearchIndexNodeForName(g_rec_scratch, dctx.rec_size, dctx.root_entry, dctx.root_list_end, name, out, &found,
                           &have_subnode, &subnode_vcn, &root_had_keys);
    if (found)
        return {};
    if (!dctx.has_alloc)
        return Err{ErrorCode::NotFound};

    // Phase 2: O(log n) B-tree VCN descent through $INDEX_ALLOCATION
    // INDX blocks (cycle-guarded, $BITMAP-gated, self-VCN verified).
    u64 visited_vcns[kMaxIndexBTreeDepth] = {};
    u32 visited_count = 0;
    bool saw_internal_subnode = false;

    while (have_subnode && visited_count < kMaxIndexBTreeDepth)
    {
        for (u32 i = 0; i < visited_count; ++i)
        {
            if (visited_vcns[i] == subnode_vcn)
                return Err{ErrorCode::Corrupt}; // cyclic B-tree VCN
        }
        visited_vcns[visited_count++] = subnode_vcn;

        u64 block_byte_off = 0;
        if (MulOverflowU64(subnode_vcn, dctx.vcn_unit_bytes, &block_byte_off))
            return Err{ErrorCode::Corrupt};
        if ((block_byte_off % dctx.block_size) != 0)
            return Err{ErrorCode::Corrupt};
        const u64 block_idx = block_byte_off / dctx.block_size;
        if (block_byte_off >= g_index_stream.total_bytes ||
            dctx.block_size > g_index_stream.total_bytes - block_byte_off)
            return Err{ErrorCode::Corrupt};
        if (!BitmapBlockInUse(dctx.bitmap, dctx.bitmap_len, block_idx))
            return Err{ErrorCode::NotFound}; // freed/ghost INDX block

        u32 b_entry = 0;
        u32 b_list_end = 0;
        RESULT_TRY(ReadAndValidateIndxBlock(v, g_index_stream, dctx.block_size, block_byte_off, /*check_vcn=*/true,
                                            subnode_vcn, &b_entry, &b_list_end));

        bool node_had_keys = false;
        have_subnode = false;
        SearchIndexNodeForName(g_indx_scratch, dctx.block_size, b_entry, b_list_end, name, out, &found, &have_subnode,
                               &subnode_vcn, &node_had_keys);
        if (found)
            return {};
        if (have_subnode)
            saw_internal_subnode = true;
    }

    if (have_subnode)
        return Err{ErrorCode::Corrupt}; // exceeded kMaxIndexBTreeDepth

    // Phase 3: compatibility fallback for synthetic flat INDX directories
    // whose $INDEX_ROOT carries 0 keys and points only at a leaf block 0
    // while additional $BITMAP-allocated blocks exist (e.g. NtfsSelfTest).
    // Real NTFS B-trees with root separator keys or internal sub-nodes
    // return NotFound directly in O(log n) without scanning.
    if (!root_had_keys && !saw_internal_subnode)
    {
        u64 total_blocks64 = g_index_stream.total_bytes / dctx.block_size;
        if (total_blocks64 > kMaxIndexBlocks)
            total_blocks64 = kMaxIndexBlocks;
        const u32 total_blocks = u32(total_blocks64);
        FindCtx fctx{name, out, false};
        for (u32 b = 0; b < total_blocks; ++b)
        {
            if (!BitmapBlockInUse(dctx.bitmap, dctx.bitmap_len, b))
                continue;
            u64 block_off = 0;
            if (MulOverflowU64(u64(b), dctx.block_size, &block_off))
                return Err{ErrorCode::Corrupt};
            const u64 block_vcn = block_off / dctx.vcn_unit_bytes;
            bool already = false;
            for (u32 i = 0; i < visited_count; ++i)
            {
                if (visited_vcns[i] == block_vcn)
                    already = true;
            }
            if (already)
                continue;
            u32 b_entry = 0;
            u32 b_list_end = 0;
            auto br = ReadAndValidateIndxBlock(v, g_index_stream, dctx.block_size, block_off, /*check_vcn=*/false, 0,
                                               &b_entry, &b_list_end);
            if (!br)
            {
                if (br.error() == ErrorCode::IoError)
                    return br;
                if (dctx.bitmap != nullptr)
                    return Err{ErrorCode::Corrupt};
                continue;
            }
            if (WalkEntryList(g_indx_scratch, dctx.block_size, b_entry, b_list_end, &FindVisitor, &fctx) && fctx.found)
                return {};
        }
    }

    return Err{ErrorCode::NotFound};
}

::duetos::core::Result<void> NtfsFindInRoot(const Volume& v, const char* name, DirEntry* out)
{
    return NtfsFindInDir(v, kRootDirRecordNum, name, out);
}

::duetos::core::Result<void> NtfsReadFile(const Volume& v, const u8* rec, const DataLocation& data, u64 offset,
                                          void* buf, u64 len, u64* out_read)
{
    NtfsGuard guard;
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (buf == nullptr || out_read == nullptr || !data.valid)
        return Err{ErrorCode::InvalidArgument};
    *out_read = 0;
    if (offset >= data.size_bytes || len == 0)
        return {}; // EOF or empty read
    u64 remaining = data.size_bytes - offset;
    if (len < remaining)
        remaining = len;
    auto* dst = static_cast<u8*>(buf);

    if (data.resident)
    {
        if (rec == nullptr)
            return Err{ErrorCode::InvalidArgument};
        u64 end_off = 0;
        if (AddOverflowU64(data.resident_offset, offset, &end_off) || AddOverflowU64(end_off, remaining, &end_off) ||
            end_off > v.mft_record_size)
            return Err{ErrorCode::Corrupt};
        const u8* src = rec + data.resident_offset + offset;
        for (u64 i = 0; i < remaining; ++i)
            dst[i] = src[i];
        *out_read = remaining;
        return {};
    }

    // Non-resident multi-run streaming read. Supports callers that built
    // DataLocation via NtfsResolveData (run_count > 0) as well as legacy
    // callers that only populated (first_lcn, run_clusters).
    DataRun fallback_run{data.first_lcn, data.run_clusters};
    const DataRun* runs = (data.run_count > 0) ? data.runs : &fallback_run;
    const u32 run_count = (data.run_count > 0) ? ((data.run_count <= kMaxDataRuns) ? data.run_count : kMaxDataRuns)
                                               : ((data.run_clusters > 0) ? 1u : 0u);
    if (run_count == 0)
        return Err{ErrorCode::Corrupt};

    // 0 is a real value here: a preallocated file nothing was written to.
    const u64 init_limit = (data.initialized_size < data.size_bytes) ? data.initialized_size : data.size_bytes;

    u64 read_from_runs = 0;
    if (offset < init_limit)
    {
        read_from_runs = init_limit - offset;
        if (read_from_runs > remaining)
            read_from_runs = remaining;
        RESULT_TRY(ReadRunStreamBytes(v, runs, run_count, offset, read_from_runs, dst, /*allow_sparse=*/true));
    }
    // Bytes past initialized_size (up to size_bytes) read as zeroes per NTFS spec.
    for (u64 i = read_from_runs; i < remaining; ++i)
        dst[i] = 0;

    *out_read = remaining;
    return {};
}

::duetos::core::Result<void> NtfsReadByReference(const Volume& v, u64 record_num, u32 expected_sequence, u64 offset,
                                                 void* buf, u64 len, u64* out_read, u64* out_size)
{
    NtfsGuard guard;
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (len != 0 && (buf == nullptr || out_read == nullptr))
        return Err{ErrorCode::InvalidArgument};
    if (out_read != nullptr)
        *out_read = 0;
    // NtfsReadMftRecord fills g_mft_scratch; nothing below reads another
    // record, so the attributes stay valid until the return.
    RESULT_TRY(NtfsReadMftRecord(v, record_num, g_mft_scratch));
    if (!RecordIsLive(v, g_mft_scratch, record_num, expected_sequence))
        return Err{ErrorCode::NotFound};
    DataLocation data{};
    RESULT_TRY(NtfsResolveData(v, g_mft_scratch, &data));
    if (out_size != nullptr)
        *out_size = data.size_bytes;
    if (len == 0)
        return {};
    return NtfsReadFile(v, g_mft_scratch, data, offset, buf, len, out_read);
}

::duetos::core::Result<void> NtfsLookupPath(const Volume& v, const char* path, DirEntry* out)
{
    NtfsGuard guard;
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (path == nullptr || out == nullptr || path[0] == '\0')
        return Err{ErrorCode::InvalidArgument};

    ByteZero(out, sizeof(*out));
    const char* p = path;
    while (*p == '/')
        ++p;
    if (*p == '\0')
    {
        out->mft_reference = kMftRecordRoot;
        out->is_directory = true;
        return {};
    }

    u64 dir_record = kMftRecordRoot;
    u32 dir_sequence = kAnySequence;
    DirEntry entry{};
    while (*p != '\0')
    {
        char comp[128];
        u32 ci = 0;
        while (*p != '\0' && *p != '/' && ci + 1 < sizeof(comp))
            comp[ci++] = *p++;
        comp[ci] = '\0';
        if (*p != '\0' && *p != '/')
            return Err{ErrorCode::InvalidArgument};
        while (*p == '/')
            ++p;
        if (ci == 0)
            continue;
        if (comp[0] == '.' && (comp[1] == '\0' || (comp[1] == '.' && comp[2] == '\0')))
            return Err{ErrorCode::InvalidArgument};

        RESULT_TRY(NtfsFindInDir(v, dir_record, comp, &entry, dir_sequence));
        if (*p != '\0')
        {
            if (!entry.is_directory)
                return Err{ErrorCode::NotFound};
            dir_record = entry.mft_reference;
            dir_sequence = entry.sequence;
        }
    }

    *out = entry;
    return {};
}

} // namespace duetos::fs::ntfs
