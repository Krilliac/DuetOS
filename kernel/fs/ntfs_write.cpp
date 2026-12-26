/*
 * DuetOS — Scoped NTFS write engine (T7-04).
 *
 * Implements ownership-gated NTFS mutations strictly for DuetOS-owned
 * writable volumes (`volume_serial == kDuetOsVolumeSerial` and writable
 * underlying block device). Foreign NTFS volumes ALWAYS return
 * ErrorCode::PermissionDenied without performing any block writes.
 *
 * Scope:
 *   - Uncompressed, unencrypted, unnamed `$DATA`, non-ADS regular files and
 *     directories (`NtfsCreateFile`, `NtfsWriteFile`, `NtfsTruncateFile`,
 *     `NtfsDeleteFile`, `NtfsRename`, `NtfsWriteMftRecord`).
 *   - Dynamic MFT `$BITMAP` (record 0) and cluster `$Bitmap` (record 6)
 *     alloc/free with rollback on I/O or out-of-space failure.
 *   - Sorted `$I30` `$INDEX_ROOT` with transparent spill to non-resident
 *     `$INDEX_ALLOCATION` INDX leaf blocks (`$BITMAP`-gated, USA-stamped).
 *   - Bounded circular `$LogFile` (record 2) transaction commit records
 *     (`RCRD` / `DLOG`) and monotonic LSN stamping on mutated MFT records.
 */

#include "fs/ntfs.h"

#include "arch/x86_64/serial.h"
#include "drivers/storage/block.h"
#include "fs/ntfs_bounds.h"
#include "fs/ntfs_internal.h"
#include "fs/ntfs_rust/include/ntfs_rust.h"
#include "log/klog.h"

namespace duetos::fs::ntfs
{

namespace
{

// Every transfer of a volume names the device generation it was probed on: a
// block handle is a slot number, and after a hot swap it names another disk.
i32 VolRead(const Volume& v, u64 lba, u32 count, void* buf)
{
    return drivers::storage::BlockDeviceReadForGeneration(v.block_handle, v.block_generation, lba, count, buf);
}

i32 VolWrite(const Volume& v, u64 lba, u32 count, const void* buf)
{
    return drivers::storage::BlockDeviceWriteForGeneration(v.block_handle, v.block_generation, lba, count, buf);
}

using namespace internal;
using ::duetos::core::Err;
using ::duetos::core::ErrorCode;
using ::duetos::core::Result;

// Transaction tags written into `$LogFile` (record 2).
constexpr u32 kJournalMagicRcrd = 0x44524352u; // "RCRD"
constexpr u32 kJournalMagicDlog = 0x474F4C44u; // "DLOG"
constexpr u32 kJournalHeaderBytes = 64;
constexpr u32 kJournalEntryBytes = 64;

constexpr u32 kJournalOpCreate = 1;
constexpr u32 kJournalOpWrite = 2;
constexpr u32 kJournalOpTruncate = 3;
constexpr u32 kJournalOpDelete = 4;
constexpr u32 kJournalOpRename = 5;

constexpr u32 kMaxRunlistEncodeBytes = 256;
constexpr u32 kMaxDirDepth = 64;
constexpr u32 kBitmapWindowBytes = 4096;

// Dedicated write-path `.bss` staging buffers. Never perform block DMA from
// kernel stack buffers; keeping distinct `.bss` slots prevents aliasing when
// calling read helpers (`NtfsReadMftRecord`, `NtfsFindInDir`, etc.).
alignas(16) constinit u8 g_w_stage_rec[kMaxMftRecordSize] = {};
alignas(16) constinit u8 g_w_child_rec[kMaxMftRecordSize] = {};
alignas(16) constinit u8 g_w_parent_rec[kMaxMftRecordSize] = {};
alignas(16) constinit u8 g_w_aux_rec[kMaxMftRecordSize] = {};
alignas(16) constinit u8 g_w_sys_rec[kMaxMftRecordSize] = {};
alignas(16) constinit u8 g_w_bm_rec[kMaxMftRecordSize] = {};
alignas(16) constinit u8 g_w_indx_buf[kMaxIndexBlockSize] = {};
alignas(16) constinit u8 g_w_io_stage[kMaxFileReadBytes] = {};
alignas(16) constinit u8 g_w_file_stage[kMaxFileReadBytes] = {};
alignas(16) constinit u8 g_w_bm_window[kBitmapWindowBytes] = {};
alignas(16) constinit u8 g_w_journal_buf[kJournalHeaderBytes] = {};

inline u32 AlignUp8(u32 v)
{
    return (v + 7u) & ~7u;
}

u32 StrLenU32(const char* s)
{
    u32 n = 0;
    while (s[n] != '\0')
        ++n;
    return n;
}

bool StrEqLocal(const char* a, const char* b)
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

void WriteUtf16Ascii(u8* dst, const char* ascii, u32 units)
{
    for (u32 i = 0; i < units; ++i)
    {
        dst[i * 2] = u8(ascii[i]);
        dst[i * 2 + 1] = 0;
    }
}

i8 EncodeSizeAsBpbByte(u32 target_bytes, u32 bytes_per_cluster)
{
    if (bytes_per_cluster != 0 && target_bytes >= bytes_per_cluster && (target_bytes % bytes_per_cluster) == 0)
    {
        const u32 clusters = target_bytes / bytes_per_cluster;
        if (clusters >= 1 && clusters <= 127)
            return static_cast<i8>(clusters);
    }
    u32 shift = 0;
    u32 tmp = target_bytes;
    while (tmp > 1)
    {
        tmp >>= 1;
        ++shift;
    }
    return static_cast<i8>(-static_cast<i32>(shift));
}

u32 AlignedFirstAttrOffset(u32 rec_size, u32 bps)
{
    constexpr u32 kUsaOff = 0x30;
    const u32 sectors = (bps != 0) ? (rec_size / bps) : 1;
    const u32 usa_end = kUsaOff + (sectors + 1u) * 2u;
    const u32 min_off = AlignUp8(usa_end);
    return (min_off < 0x38u) ? 0x38u : min_off;
}

// The sequence number a record gets when it is freed or taken again: never 0,
// which means "not set", and never the one before.
u16 NextSequence(u16 sequence)
{
    return (sequence == 0 || sequence == 0xFFFFu) ? u16(1) : u16(sequence + 1u);
}

// The 64-bit file reference as it is stored in directory entry `e`.
u64 EntryReference(const DirEntry& e)
{
    return e.mft_reference | (u64(e.sequence) << 48);
}

// Before a change made through directory entry `e`: `rec`, the record it names,
// must be in use and be the same file. An entry left over from an earlier use
// of the record would make the change hit another file.
Result<void> RequireEntryTarget(const Volume& v, const DirEntry& e, const u8* rec)
{
    const u16 flags = LoadLe16(rec + 0x16);
    if ((flags & 0x0001u) == 0)
        return Err{ErrorCode::NotFound};
    if (!RecordIsLive(v, rec, e.mft_reference, e.sequence) || ((flags & 0x0002u) != 0) != e.is_directory)
        return Err{ErrorCode::Corrupt};
    return {};
}

// Names are not counted, so a file with several must keep all of them.
Result<void> RequireSingleName(const u8* rec)
{
    if (LoadLe16(rec + 0x12) > 1u)
        return Err{ErrorCode::Unsupported};
    return {};
}

Result<void> RequireWritableVolume(const Volume& v)
{
    if (!NtfsVolumeIsWritable(&v))
        return Err{ErrorCode::PermissionDenied};
    if (v.mft_record_size == 0 || v.mft_record_size > kMaxMftRecordSize)
        return Err{ErrorCode::InvalidArgument};
    const u32 dev_bps = drivers::storage::BlockDeviceSectorSize(v.block_handle);
    if (!ValidateNtfsSectorGeometry(v.bytes_per_sector, dev_bps, v.sectors_per_cluster,
                                    static_cast<u32>(sizeof(g_w_io_stage))))
        return Err{ErrorCode::InvalidArgument};
    if ((v.mft_record_size % v.bytes_per_sector) != 0)
        return Err{ErrorCode::InvalidArgument};
    return {};
}

// Stream writes through `g_w_io_stage` across `runs[0..run_count)`.
// Partial sectors are read-modified cleanly via static `.bss` DMA staging.
Result<void> WriteRunStreamBytes(const Volume& v, const DataRun* runs, u32 run_count, u64 stream_off, u64 len,
                                 const u8* src)
{
    if (len == 0)
        return {};
    if (src == nullptr)
        return Err{ErrorCode::InvalidArgument};
    const u32 bps = v.bytes_per_sector;
    const u32 bpc = bps * u32(v.sectors_per_cluster);
    if (bpc == 0)
        return Err{ErrorCode::InvalidArgument};

    u64 stream_end = 0;
    if (AddOverflowU64(stream_off, len, &stream_end))
        return Err{ErrorCode::InvalidArgument};

    const u32 max_window_sectors = u32(sizeof(g_w_io_stage) / bps);
    u64 written = 0;
    u64 run_start = 0;

    for (u32 r = 0; r < run_count && written < len; ++r)
    {
        u64 run_bytes = 0;
        u64 run_end = 0;
        if (MulOverflowU64(runs[r].clusters, bpc, &run_bytes) || AddOverflowU64(run_start, run_bytes, &run_end))
            return Err{ErrorCode::Corrupt};

        const u64 cur_pos = stream_off + written;
        if (cur_pos >= run_end)
        {
            run_start = run_end;
            continue;
        }
        if (runs[r].lcn == kSparseLcn)
            return Err{ErrorCode::Unsupported};

        u64 take = run_end - cur_pos;
        if (take > len - written)
            take = len - written;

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

            u64 avail = need_sectors * bps - in_sector;
            if (avail > left)
                avail = left;

            const bool full_aligned = (in_sector == 0 && (avail % bps) == 0);
            if (!full_aligned)
            {
                if (VolRead(v, lba, u32(need_sectors), g_w_io_stage) < 0)
                    return Err{ErrorCode::IoError};
            }
            ByteCopy(g_w_io_stage + in_sector, src + written, avail);
            if (VolWrite(v, lba, u32(need_sectors), g_w_io_stage) < 0)
                return Err{ErrorCode::IoError};

            written += avail;
            run_cursor += avail;
            left -= avail;
        }
        run_start = run_end;
    }

    if (written < len)
        return Err{ErrorCode::IoError};
    return {};
}

// Zero-fill a byte range inside a non-resident runlist without touching caller memory.
Result<void> ZeroRunStreamBytes(const Volume& v, const DataRun* runs, u32 run_count, u64 stream_off, u64 len)
{
    ByteZero(g_w_file_stage, sizeof(g_w_file_stage));
    u64 pos = 0;
    while (pos < len)
    {
        u64 chunk = len - pos;
        if (chunk > sizeof(g_w_file_stage))
            chunk = sizeof(g_w_file_stage);
        RESULT_TRY(WriteRunStreamBytes(v, runs, run_count, stream_off + pos, chunk, g_w_file_stage));
        pos += chunk;
    }
    return {};
}

// Write one fixed-up MFT record buffer `rec` onto disk, stamping its LSN
// and fresh USA sequence.
Result<void> WriteMftRecordInternal(Volume& v, u64 record_num, const u8* rec)
{
    RESULT_TRY(RequireWritableVolume(v));
    if (rec == nullptr)
        return Err{ErrorCode::InvalidArgument};
    const u32 rec_size = v.mft_record_size;
    const u16 bps = v.bytes_per_sector;
    if (LoadLe32(rec) != kFileRecordMagic)
        return Err{ErrorCode::InvalidArgument};
    const u16 first_attr = LoadLe16(rec + 0x14);
    if (first_attr < 0x18 || first_attr >= rec_size)
        return Err{ErrorCode::InvalidArgument};

    u64 byte_off = 0;
    u64 byte_end = 0;
    if (MulOverflowU64(record_num, rec_size, &byte_off) || AddOverflowU64(byte_off, rec_size, &byte_end))
        return Err{ErrorCode::InvalidArgument};
    if (v.mft_data.valid && !v.mft_data.resident && v.mft_data.size_bytes != 0 && byte_end > v.mft_data.size_bytes)
        return Err{ErrorCode::OutOfMemory};

    ByteCopy(g_w_stage_rec, rec, rec_size);
    if (LoadLe64(g_w_stage_rec + 0x08) < v.journal_lsn)
        StoreLe64(g_w_stage_rec + 0x08, v.journal_lsn);

    const u16 sectors = u16(rec_size / bps);
    const u16 usa_bytes = u16((sectors + 1u) * 2u);
    u16 usa_off = LoadLe16(g_w_stage_rec + 4);
    if (usa_off < 0x28 || u32(usa_off) + usa_bytes > first_attr || u32(usa_off) + usa_bytes > u32(bps) - 2u)
        usa_off = 0x30;
    if (u32(usa_off) + usa_bytes > first_attr)
        return Err{ErrorCode::Corrupt};

    const u16 old_usn = LoadLe16(g_w_stage_rec + usa_off);
    const u16 next_usn = (old_usn == 0 || old_usn == 0xFFFFu) ? 1u : u16(old_usn + 1u);
    if (!duetos_ntfs_stamp_usa(g_w_stage_rec, rec_size, bps, usa_off, next_usn))
        return Err{ErrorCode::Corrupt};

    if (record_num > 0 && v.mft_data.valid && !v.mft_data.resident && v.mft_data.run_count > 0 &&
        (v.mft_data.run_count > 1 || v.mft_data.first_lcn != v.mft_lcn))
    {
        return WriteRunStreamBytes(v, v.mft_data.runs, v.mft_data.run_count, byte_off, rec_size, g_w_stage_rec);
    }

    const u32 sectors_per_rec = rec_size / bps;
    u64 mft_start_lba = 0;
    u64 rec_off_sec = 0;
    u64 rec_lba = 0;
    u64 rec_end_lba = 0;
    if (MulOverflowU64(v.mft_lcn, v.sectors_per_cluster, &mft_start_lba) ||
        MulOverflowU64(record_num, sectors_per_rec, &rec_off_sec) ||
        AddOverflowU64(mft_start_lba, rec_off_sec, &rec_lba) || AddOverflowU64(rec_lba, sectors_per_rec, &rec_end_lba))
        return Err{ErrorCode::InvalidArgument};
    if (v.total_sectors != 0 && rec_end_lba > v.total_sectors)
        return Err{ErrorCode::IoError};
    if (VolWrite(v, rec_lba, sectors_per_rec, g_w_stage_rec) < 0)
        return Err{ErrorCode::IoError};
    return {};
}

// ---------------------------------------------------------------------------
// Attribute table manipulation inside a fixed-up MFT record buffer.
// ---------------------------------------------------------------------------

bool AttrNameMatches(const u8* attr, u32 attr_len, const char* ascii_name)
{
    const u8 name_len = attr[9];
    if (ascii_name == nullptr || ascii_name[0] == '\0')
        return name_len == 0;
    const u32 want_len = StrLenU32(ascii_name);
    if (name_len != want_len)
        return false;
    const u16 name_off = LoadLe16(attr + 0x0A);
    if (u32(name_off) + u32(name_len) * 2u > attr_len)
        return false;
    for (u32 i = 0; i < want_len; ++i)
    {
        if (LoadLe16(attr + name_off + i * 2) != u16(u8(ascii_name[i])))
            return false;
    }
    return true;
}

// Offset (from `rec`) and length of the value of the resident attribute at
// `attr`. The value lies behind the attribute's header and inside the attribute.
Result<void> ResidentValue(const u8* rec, u32 rec_size, u32 attr, u32* out_off, u32* out_len)
{
    if (attr == 0 || u64(attr) + kMinAttributeBytes > rec_size || rec[attr + 8] != 0)
        return Err{ErrorCode::Corrupt};
    const u32 attr_len = LoadLe32(rec + attr + 4);
    const u32 val_len = LoadLe32(rec + attr + 0x10);
    const u16 val_off = LoadLe16(rec + attr + 0x14);
    if (attr_len < kMinAttributeBytes || u64(attr) + attr_len > rec_size || val_off < kMinAttributeBytes ||
        u64(val_off) + val_len > attr_len)
        return Err{ErrorCode::Corrupt};
    *out_off = attr + val_off;
    *out_len = val_len;
    return {};
}

bool LocateAttributes(const u8* rec, u32 rec_size, u32 want_type, const char* ascii_name, bool* out_found, u32* out_off,
                      u32* out_len, u32* out_insert_off, u32* out_end_off)
{
    *out_found = false;
    *out_off = 0;
    *out_len = 0;
    if (rec_size < 0x18)
        return false;
    const u16 first = LoadLe16(rec + 0x14);
    if (first < 0x18 || first >= rec_size)
        return false;
    u32 off = first;
    bool insert_set = false;
    u32 insert_off = first;

    while (off + 4 <= rec_size)
    {
        const u32 ty = LoadLe32(rec + off);
        if (ty == kAttrTypeEnd)
        {
            if (!insert_set)
                insert_off = off;
            *out_insert_off = insert_off;
            *out_end_off = off;
            return true;
        }
        if (off + 8 > rec_size)
            return false;
        const u32 len = LoadLe32(rec + off + 4);
        if (len < kMinAttributeBytes || u64(off) + len > rec_size)
            return false;
        if (!*out_found && ty == want_type && AttrNameMatches(rec + off, len, ascii_name))
        {
            *out_found = true;
            *out_off = off;
            *out_len = len;
            insert_off = off;
            insert_set = true;
        }
        else if (!insert_set && ty > want_type)
        {
            insert_off = off;
            insert_set = true;
        }
        off += len;
    }
    return false;
}

Result<void> UpsertAttribute(u8* rec, u32 rec_size, u32 want_type, const char* ascii_name, const u8* new_attr,
                             u32 new_len)
{
    if (new_attr == nullptr || new_len < 0x10 || (new_len & 7u) != 0)
        return Err{ErrorCode::InvalidArgument};
    bool found = false;
    u32 old_off = 0;
    u32 old_len = 0;
    u32 ins_off = 0;
    u32 end_off = 0;
    if (!LocateAttributes(rec, rec_size, want_type, ascii_name, &found, &old_off, &old_len, &ins_off, &end_off))
        return Err{ErrorCode::Corrupt};

    const u32 base = found ? old_len : 0u;
    if (end_off < base)
        return Err{ErrorCode::Corrupt};
    const u64 new_end = u64(end_off - base) + new_len;
    if (new_end + 4u > rec_size)
        return Err{ErrorCode::BufferTooSmall};

    const u32 target_off = found ? old_off : ins_off;
    const u32 tail_start = target_off + base;
    const u32 tail_bytes = end_off - tail_start;
    const u32 new_tail_start = target_off + new_len;

    if (new_tail_start < tail_start)
    {
        for (u32 i = 0; i < tail_bytes; ++i)
            rec[new_tail_start + i] = rec[tail_start + i];
    }
    else if (new_tail_start > tail_start)
    {
        for (u32 i = tail_bytes; i > 0; --i)
            rec[new_tail_start + i - 1] = rec[tail_start + i - 1];
    }
    ByteCopy(rec + target_off, new_attr, new_len);

    const u32 end_u32 = u32(new_end);
    ByteZero(rec + end_u32, rec_size - end_u32);
    StoreLe32(rec + end_u32, kAttrTypeEnd);
    const u32 used_bytes = (end_u32 + 8u <= rec_size) ? (end_u32 + 8u) : (end_u32 + 4u);
    StoreLe32(rec + 0x18, used_bytes);
    StoreLe32(rec + 0x1C, rec_size);
    return {};
}

u32 BuildResidentAttr(u8* out, u32 cap, u32 type, const char* name, const void* val, u32 val_len, u8* out_val_off)
{
    const u8 name_len = (name != nullptr && name[0] != '\0') ? u8(StrLenU32(name)) : 0;
    const u16 val_off = u16(0x18u + u32(name_len) * 2u);
    const u32 attr_len = AlignUp8(u32(val_off) + val_len);
    if (attr_len > cap)
        return 0;
    ByteZero(out, attr_len);
    StoreLe32(out + 0x00, type);
    StoreLe32(out + 0x04, attr_len);
    out[0x08] = 0;
    out[0x09] = name_len;
    StoreLe16(out + 0x0A, name_len ? 0x18u : 0u);
    StoreLe32(out + 0x10, val_len);
    StoreLe16(out + 0x14, val_off);
    if (name_len != 0)
        WriteUtf16Ascii(out + 0x18, name, name_len);
    if (val != nullptr && val_len > 0)
        ByteCopy(out + val_off, val, val_len);
    if (out_val_off != nullptr)
        *out_val_off = u8(val_off);
    return attr_len;
}

Result<u32> BuildNonResidentAttr(u8* out, u32 cap, u32 type, const char* name, const DataRun* runs, u32 run_count,
                                 u64 alloc_size, u64 data_size, u64 init_size)
{
    if (run_count == 0)
        return Err{ErrorCode::InvalidArgument};
    u64 lcn_arr[kMaxIndexRuns];
    u64 len_arr[kMaxIndexRuns];
    if (run_count > kMaxIndexRuns)
        return Err{ErrorCode::OutOfMemory};
    u64 total_clusters = 0;
    for (u32 i = 0; i < run_count; ++i)
    {
        if (runs[i].lcn == kSparseLcn || runs[i].clusters == 0)
            return Err{ErrorCode::Unsupported};
        lcn_arr[i] = runs[i].lcn;
        len_arr[i] = runs[i].clusters;
        if (AddOverflowU64(total_clusters, runs[i].clusters, &total_clusters))
            return Err{ErrorCode::Overflow};
    }

    u8 runlist_buf[kMaxRunlistEncodeBytes];
    u32 runlist_bytes = 0;
    if (!duetos_ntfs_encode_runlist(lcn_arr, len_arr, run_count, runlist_buf, sizeof(runlist_buf), &runlist_bytes))
        return Err{ErrorCode::OutOfMemory};

    const u8 name_len = (name != nullptr && name[0] != '\0') ? u8(StrLenU32(name)) : 0;
    const u16 mp_off = u16(0x40u + u32(name_len) * 2u);
    const u32 attr_len = AlignUp8(u32(mp_off) + runlist_bytes);
    if (attr_len > cap)
        return Err{ErrorCode::BufferTooSmall};

    ByteZero(out, attr_len);
    StoreLe32(out + 0x00, type);
    StoreLe32(out + 0x04, attr_len);
    out[0x08] = 1;
    out[0x09] = name_len;
    StoreLe16(out + 0x0A, name_len ? 0x40u : 0u);
    StoreLe16(out + 0x20, mp_off);
    StoreLe64(out + 0x10, 0); // start_vcn
    StoreLe64(out + 0x18, (total_clusters > 0) ? (total_clusters - 1) : 0);
    StoreLe64(out + 0x28, alloc_size);
    StoreLe64(out + 0x30, data_size);
    StoreLe64(out + 0x38, init_size);
    if (name_len != 0)
        WriteUtf16Ascii(out + 0x40, name, name_len);
    ByteCopy(out + mp_off, runlist_buf, runlist_bytes);
    return attr_len;
}

void BuildFileNameValue(u8* dst, u32 key_len, u64 parent_ref_with_seq, u64 alloc_sz, u64 data_sz, u32 file_attrs,
                        const char* name, u8 name_units)
{
    ByteZero(dst, key_len);
    StoreLe64(dst + 0x00, parent_ref_with_seq);
    StoreLe64(dst + 0x28, alloc_sz);
    StoreLe64(dst + 0x30, data_sz);
    StoreLe32(dst + 0x38, file_attrs);
    dst[0x40] = name_units;
    dst[0x41] = 3; // Win32 + DOS namespace
    WriteUtf16Ascii(dst + 0x42, name, name_units);
}

// ---------------------------------------------------------------------------
// `$LogFile` (MFT record 2) bounded transaction metadata commit.
// ---------------------------------------------------------------------------

void CommitJournalEntry(Volume& v, u32 op_tag, u64 target_mft, u64 aux_mft)
{
    ++v.journal_lsn;
    if (v.journal_lsn == 0)
        v.journal_lsn = 1;

    if (!NtfsReadMftRecord(v, kMftRecordLogFile, g_w_sys_rec))
        return;
    DataLocation log_data{};
    if (!NtfsResolveData(v, g_w_sys_rec, &log_data) || !log_data.valid || log_data.resident)
        return;
    if (log_data.size_bytes < kJournalHeaderBytes + kJournalEntryBytes)
        return;

    const u64 ring_bytes = log_data.size_bytes - kJournalHeaderBytes;
    const u64 slot_count = ring_bytes / kJournalEntryBytes;
    if (slot_count == 0)
        return;
    const u64 slot_idx = (v.journal_lsn - 1) % slot_count;
    const u64 slot_off = kJournalHeaderBytes + slot_idx * kJournalEntryBytes;

    // Write bounded commit entry first, then update restart header at offset 0.
    ByteZero(g_w_journal_buf, sizeof(g_w_journal_buf));
    StoreLe32(g_w_journal_buf + 0x00, kJournalMagicDlog);
    StoreLe32(g_w_journal_buf + 0x04, kJournalEntryBytes);
    StoreLe64(g_w_journal_buf + 0x08, v.journal_lsn);
    StoreLe32(g_w_journal_buf + 0x10, op_tag);
    StoreLe64(g_w_journal_buf + 0x18, target_mft);
    StoreLe64(g_w_journal_buf + 0x20, aux_mft);
    if (!WriteRunStreamBytes(v, log_data.runs, log_data.run_count, slot_off, kJournalEntryBytes, g_w_journal_buf))
        return;

    ByteZero(g_w_journal_buf, sizeof(g_w_journal_buf));
    StoreLe32(g_w_journal_buf + 0x00, kJournalMagicRcrd);
    StoreLe32(g_w_journal_buf + 0x04, kJournalHeaderBytes);
    StoreLe64(g_w_journal_buf + 0x08, v.journal_lsn);
    StoreLe32(g_w_journal_buf + 0x10, op_tag);
    StoreLe64(g_w_journal_buf + 0x18, target_mft);
    StoreLe64(g_w_journal_buf + 0x20, slot_off);
    (void)WriteRunStreamBytes(v, log_data.runs, log_data.run_count, 0, kJournalHeaderBytes, g_w_journal_buf);
}

// ---------------------------------------------------------------------------
// Cluster `$Bitmap` (record 6) & MFT `$BITMAP` (record 0) helpers.
// ---------------------------------------------------------------------------

Result<void> LoadClusterBitmapData(const Volume& v, DataLocation* out_loc, u64* out_total_clusters)
{
    RESULT_TRY(NtfsReadMftRecord(v, kMftRecordBitmap, g_w_bm_rec));
    RESULT_TRY(NtfsResolveData(v, g_w_bm_rec, out_loc));
    if (!out_loc->valid || out_loc->resident || out_loc->size_bytes == 0)
        return Err{ErrorCode::Corrupt};
    const u64 dev_sectors =
        (v.total_sectors != 0) ? v.total_sectors : drivers::storage::BlockDeviceSectorCount(v.block_handle);
    if (v.sectors_per_cluster == 0)
        return Err{ErrorCode::InvalidArgument};
    const u64 total_clusters = dev_sectors / v.sectors_per_cluster;
    const u64 max_bm_bits = out_loc->size_bytes * 8ull;
    *out_total_clusters = (total_clusters < max_bm_bits) ? total_clusters : max_bm_bits;
    if (*out_total_clusters == 0)
        return Err{ErrorCode::Corrupt};
    return {};
}

Result<void> FlipBitmapRange(const Volume& v, const DataLocation& bm_loc, u64 start_bit, u64 bit_count, bool set_bits)
{
    if (bit_count == 0)
        return {};
    u64 bit = start_bit;
    u64 remaining = bit_count;
    while (remaining > 0)
    {
        const u64 win_byte_off = (bit / 8ull / kBitmapWindowBytes) * kBitmapWindowBytes;
        if (win_byte_off >= bm_loc.size_bytes)
            return Err{ErrorCode::Corrupt};
        u64 win_len = bm_loc.size_bytes - win_byte_off;
        if (win_len > kBitmapWindowBytes)
            win_len = kBitmapWindowBytes;

        RESULT_TRY(ReadRunStreamBytes(v, bm_loc.runs, bm_loc.run_count, win_byte_off, win_len, g_w_bm_window, true));
        const u64 win_end_bit = (win_byte_off + win_len) * 8ull;
        while (remaining > 0 && bit < win_end_bit)
        {
            const u64 local_bit = bit - win_byte_off * 8ull;
            const bool ok = set_bits ? duetos_ntfs_bitmap_set(g_w_bm_window, u32(win_len), local_bit)
                                     : duetos_ntfs_bitmap_clear(g_w_bm_window, u32(win_len), local_bit);
            if (!ok)
                return Err{ErrorCode::Corrupt};
            ++bit;
            --remaining;
        }
        RESULT_TRY(WriteRunStreamBytes(v, bm_loc.runs, bm_loc.run_count, win_byte_off, win_len, g_w_bm_window));
    }
    return {};
}

// Add the clusters of `runs` to `*io_total`; Corrupt once they are more than the
// volume has. Such runs overlap, and freeing them would clear the bits of other
// files and walk the bitmap once per run.
Result<void> CountRunClusters(const DataRun* runs, u32 run_count, u64 total_clusters, u64* io_total)
{
    for (u32 i = 0; i < run_count; ++i)
    {
        if (runs[i].lcn == kSparseLcn)
            continue;
        if (runs[i].clusters > total_clusters - *io_total)
            return Err{ErrorCode::Corrupt};
        *io_total += runs[i].clusters;
    }
    return {};
}

Result<void> FreeClusterRuns(const Volume& v, const DataRun* runs, u32 run_count)
{
    if (run_count == 0)
        return {};
    DataLocation bm_loc{};
    u64 total_clusters = 0;
    RESULT_TRY(LoadClusterBitmapData(v, &bm_loc, &total_clusters));
    for (u32 i = 0; i < run_count; ++i)
    {
        if (runs[i].lcn == kSparseLcn || runs[i].clusters == 0)
            continue;
        if (runs[i].lcn >= total_clusters || runs[i].clusters > total_clusters - runs[i].lcn)
            continue;
        RESULT_TRY(FlipBitmapRange(v, bm_loc, runs[i].lcn, runs[i].clusters, false));
    }
    return {};
}

// Allocate `need_clusters` from cluster `$Bitmap` (record 6), coalescing
// adjacent clusters into runs in `out_runs[0..max_runs)`. Full rollback if
// space runs out or disk write fails partway.
Result<void> AllocClusters(const Volume& v, u64 need_clusters, DataRun* out_runs, u32 max_runs, u32* out_run_count)
{
    *out_run_count = 0;
    if (need_clusters == 0)
        return {};
    if (out_runs == nullptr || max_runs == 0)
        return Err{ErrorCode::InvalidArgument};

    DataLocation bm_loc{};
    u64 total_clusters = 0;
    RESULT_TRY(LoadClusterBitmapData(v, &bm_loc, &total_clusters));

    u64 allocated = 0;
    u32 count = 0;
    u64 cursor_bit = 1; // never allocate boot cluster 0

    while (allocated < need_clusters && cursor_bit < total_clusters)
    {
        const u64 win_byte_off = (cursor_bit / 8ull / kBitmapWindowBytes) * kBitmapWindowBytes;
        if (win_byte_off >= bm_loc.size_bytes)
            break;
        u64 win_len = bm_loc.size_bytes - win_byte_off;
        if (win_len > kBitmapWindowBytes)
            win_len = kBitmapWindowBytes;

        auto rd = ReadRunStreamBytes(v, bm_loc.runs, bm_loc.run_count, win_byte_off, win_len, g_w_bm_window, true);
        if (!rd)
        {
            (void)FreeClusterRuns(v, out_runs, count);
            *out_run_count = 0;
            return rd;
        }

        const u64 win_start_bit = win_byte_off * 8ull;
        const u64 win_end_bit = win_start_bit + win_len * 8ull;
        const u64 win_total_bits = (total_clusters < win_end_bit) ? (total_clusters - win_start_bit) : (win_len * 8ull);
        bool dirty = false;
        u64 local_cursor = cursor_bit - win_start_bit;

        while (allocated < need_clusters && local_cursor < win_total_bits)
        {
            u64 local_free = 0;
            if (!duetos_ntfs_bitmap_find_free(g_w_bm_window, u32(win_len), win_total_bits, local_cursor, &local_free))
            {
                local_cursor = win_total_bits;
                break;
            }
            if (!duetos_ntfs_bitmap_set(g_w_bm_window, u32(win_len), local_free))
            {
                local_cursor = win_total_bits;
                break;
            }
            dirty = true;
            const u64 abs_lcn = win_start_bit + local_free;
            if (count > 0 && out_runs[count - 1].lcn + out_runs[count - 1].clusters == abs_lcn)
            {
                out_runs[count - 1].clusters++;
            }
            else if (count < max_runs)
            {
                out_runs[count].lcn = abs_lcn;
                out_runs[count].clusters = 1;
                ++count;
            }
            else
            {
                (void)duetos_ntfs_bitmap_clear(g_w_bm_window, u32(win_len), local_free);
                (void)FreeClusterRuns(v, out_runs, count);
                *out_run_count = 0;
                return Err{ErrorCode::OutOfMemory};
            }
            ++allocated;
            local_cursor = local_free + 1;
        }

        if (dirty)
        {
            auto wr = WriteRunStreamBytes(v, bm_loc.runs, bm_loc.run_count, win_byte_off, win_len, g_w_bm_window);
            if (!wr)
            {
                (void)FreeClusterRuns(v, out_runs, count);
                *out_run_count = 0;
                return wr;
            }
        }
        cursor_bit = win_start_bit + win_total_bits;
    }

    if (allocated < need_clusters)
    {
        (void)FreeClusterRuns(v, out_runs, count);
        *out_run_count = 0;
        return Err{ErrorCode::OutOfMemory};
    }
    *out_run_count = count;
    return {};
}

// Grow `$MFT` (record 0) `$DATA` and `$BITMAP` by 8 more MFT record slots when
// all existing MFT bitmap slots are full.
Result<u64> GrowMftTable(Volume& v)
{
    RESULT_TRY(NtfsReadMftRecord(v, kMftRecordMft, g_w_sys_rec));
    DataLocation mft_loc{};
    RESULT_TRY(NtfsResolveData(v, g_w_sys_rec, &mft_loc));
    if (!mft_loc.valid || mft_loc.resident || mft_loc.run_count == 0)
        return Err{ErrorCode::Corrupt};

    const u32 rec_size = v.mft_record_size;
    const u32 bpc = u32(v.bytes_per_sector) * u32(v.sectors_per_cluster);
    constexpr u64 kGrowSlots = 8;
    const u64 grow_bytes = kGrowSlots * rec_size;
    const u64 grow_clusters = (grow_bytes + bpc - 1) / bpc;

    DataRun new_runs[kMaxDataRuns];
    u32 new_run_count = 0;
    RESULT_TRY(AllocClusters(v, grow_clusters, new_runs, kMaxDataRuns, &new_run_count));

    DataRun combined[kMaxDataRuns];
    u32 comb_count = 0;
    for (u32 i = 0; i < mft_loc.run_count; ++i)
        combined[comb_count++] = mft_loc.runs[i];
    for (u32 i = 0; i < new_run_count; ++i)
    {
        if (comb_count > 0 && combined[comb_count - 1].lcn + combined[comb_count - 1].clusters == new_runs[i].lcn)
        {
            combined[comb_count - 1].clusters += new_runs[i].clusters;
        }
        else if (comb_count < kMaxDataRuns)
        {
            combined[comb_count++] = new_runs[i];
        }
        else
        {
            (void)FreeClusterRuns(v, new_runs, new_run_count);
            return Err{ErrorCode::OutOfMemory};
        }
    }

    auto zres = ZeroRunStreamBytes(v, new_runs, new_run_count, 0, grow_clusters * bpc);
    if (!zres)
    {
        (void)FreeClusterRuns(v, new_runs, new_run_count);
        return Err{zres.error()};
    }

    const u64 old_records = mft_loc.size_bytes / rec_size;
    const u64 actual_new_bytes = grow_clusters * bpc;
    const u64 new_total_bytes = mft_loc.size_bytes + actual_new_bytes;
    const u64 new_total_records = new_total_bytes / rec_size;

    u32 old_bm_val = 0;
    u32 old_bm_len = 0;
    if (!ResidentValue(g_w_sys_rec, rec_size, FindAttribute(g_w_sys_rec, rec_size, kAttrTypeBitmap), &old_bm_val,
                       &old_bm_len))
    {
        (void)FreeClusterRuns(v, new_runs, new_run_count);
        return Err{ErrorCode::Corrupt};
    }
    const u32 new_bm_len = u32((new_total_records + 7) / 8);
    if (new_bm_len > 256)
    {
        (void)FreeClusterRuns(v, new_runs, new_run_count);
        return Err{ErrorCode::OutOfMemory};
    }

    u8 bm_copy[256];
    ByteZero(bm_copy, sizeof(bm_copy));
    const u32 copy_len = (old_bm_len < sizeof(bm_copy)) ? old_bm_len : u32(sizeof(bm_copy));
    ByteCopy(bm_copy, g_w_sys_rec + old_bm_val, copy_len);

    u8 attr_tmp[512];
    auto data_attr = BuildNonResidentAttr(attr_tmp, sizeof(attr_tmp), kAttrTypeData, nullptr, combined, comb_count,
                                          new_total_bytes, new_total_bytes, new_total_bytes);
    if (!data_attr || !UpsertAttribute(g_w_sys_rec, rec_size, kAttrTypeData, nullptr, attr_tmp, data_attr.value()))
    {
        (void)FreeClusterRuns(v, new_runs, new_run_count);
        return Err{ErrorCode::OutOfMemory};
    }

    const u32 bm_attr_len =
        BuildResidentAttr(attr_tmp, sizeof(attr_tmp), kAttrTypeBitmap, nullptr, bm_copy, new_bm_len, nullptr);
    if (bm_attr_len == 0 || !UpsertAttribute(g_w_sys_rec, rec_size, kAttrTypeBitmap, nullptr, attr_tmp, bm_attr_len))
    {
        (void)FreeClusterRuns(v, new_runs, new_run_count);
        return Err{ErrorCode::OutOfMemory};
    }

    const u32 bmo = FindAttribute(g_w_sys_rec, rec_size, kAttrTypeBitmap);
    if (bmo == 0 || bmo + 0x18u > rec_size || g_w_sys_rec[bmo + 8] != 0)
    {
        (void)FreeClusterRuns(v, new_runs, new_run_count);
        return Err{ErrorCode::Corrupt};
    }
    const u16 bm_val_off = LoadLe16(g_w_sys_rec + bmo + 0x14);
    if (bm_val_off < 0x18u || u64(bmo) + bm_val_off + new_bm_len > rec_size ||
        !duetos_ntfs_bitmap_set(g_w_sys_rec + bmo + bm_val_off, new_bm_len, old_records))
    {
        (void)FreeClusterRuns(v, new_runs, new_run_count);
        return Err{ErrorCode::Corrupt};
    }

    auto wres = WriteMftRecordInternal(v, kMftRecordMft, g_w_sys_rec);
    if (!wres)
    {
        (void)FreeClusterRuns(v, new_runs, new_run_count);
        return Err{wres.error()};
    }

    // Refresh cached $MFT runlist on the mounted Volume.
    (void)NtfsResolveData(v, g_w_sys_rec, &v.mft_data);
    return old_records;
}

Result<void> AllocMftRecord(Volume& v, u64* out_record_num)
{
    *out_record_num = 0;
    RESULT_TRY(NtfsReadMftRecord(v, kMftRecordMft, g_w_sys_rec));
    const u32 rec_size = v.mft_record_size;
    DataLocation mft_loc{};
    RESULT_TRY(NtfsResolveData(v, g_w_sys_rec, &mft_loc));
    if (!mft_loc.valid || mft_loc.resident)
        return Err{ErrorCode::Corrupt};
    const u64 max_records = mft_loc.size_bytes / rec_size;

    const u32 bm_off = FindAttribute(g_w_sys_rec, rec_size, kAttrTypeBitmap);
    if (bm_off == 0)
        return Err{ErrorCode::Corrupt};
    if (g_w_sys_rec[bm_off + 8] == 0)
    {
        u32 val = 0;
        u32 val_len = 0;
        RESULT_TRY(ResidentValue(g_w_sys_rec, rec_size, bm_off, &val, &val_len));
        u64 free_bit = 0;
        if (duetos_ntfs_bitmap_find_free(g_w_sys_rec + val, val_len, max_records, kFirstUserMftRecord, &free_bit))
        {
            if (!duetos_ntfs_bitmap_set(g_w_sys_rec + val, val_len, free_bit))
                return Err{ErrorCode::Corrupt};
            RESULT_TRY(WriteMftRecordInternal(v, kMftRecordMft, g_w_sys_rec));
            *out_record_num = free_bit;
            return {};
        }
        auto grown = GrowMftTable(v);
        if (!grown)
            return Err{grown.error()};
        *out_record_num = grown.value();
        return {};
    }

    DataLocation bm_loc{};
    const u32 bpc = u32(v.bytes_per_sector) * u32(v.sectors_per_cluster);
    RESULT_TRY(DecodeRunlist(g_w_sys_rec, rec_size, bm_off, bpc, bm_loc.runs, kMaxDataRuns, &bm_loc.run_count,
                             &bm_loc.size_bytes));
    const u64 data_sz = LoadLe64(g_w_sys_rec + bm_off + 0x30);
    if (data_sz != 0 && data_sz < bm_loc.size_bytes)
        bm_loc.size_bytes = data_sz;
    bm_loc.valid = true;

    const u64 total_bits = (max_records < bm_loc.size_bytes * 8ull) ? max_records : (bm_loc.size_bytes * 8ull);
    u64 cursor_bit = kFirstUserMftRecord;
    while (cursor_bit < total_bits)
    {
        const u64 win_byte_off = (cursor_bit / 8ull / kBitmapWindowBytes) * kBitmapWindowBytes;
        u64 win_len = bm_loc.size_bytes - win_byte_off;
        if (win_len > kBitmapWindowBytes)
            win_len = kBitmapWindowBytes;
        RESULT_TRY(ReadRunStreamBytes(v, bm_loc.runs, bm_loc.run_count, win_byte_off, win_len, g_w_bm_window, true));
        const u64 win_start = win_byte_off * 8ull;
        const u64 win_cap = ((win_start + win_len * 8ull) > total_bits) ? (total_bits - win_start) : (win_len * 8ull);
        u64 local_free = 0;
        if (duetos_ntfs_bitmap_find_free(g_w_bm_window, u32(win_len), win_cap, cursor_bit - win_start, &local_free))
        {
            if (!duetos_ntfs_bitmap_set(g_w_bm_window, u32(win_len), local_free))
                return Err{ErrorCode::Corrupt};
            RESULT_TRY(WriteRunStreamBytes(v, bm_loc.runs, bm_loc.run_count, win_byte_off, win_len, g_w_bm_window));
            *out_record_num = win_start + local_free;
            return {};
        }
        cursor_bit = win_start + win_cap;
    }
    return Err{ErrorCode::OutOfMemory};
}

// Clear the `$MFT` `$BITMAP` bit of `record_num`. With `check_only` nothing is
// written: the result says whether the bitmap is sound enough to do it later.
Result<void> FreeMftRecordSlot(Volume& v, u64 record_num, bool check_only = false)
{
    if (record_num < kFirstUserMftRecord)
        return Err{ErrorCode::PermissionDenied};
    RESULT_TRY(NtfsReadMftRecord(v, kMftRecordMft, g_w_sys_rec));
    const u32 rec_size = v.mft_record_size;
    const u32 bm_off = FindAttribute(g_w_sys_rec, rec_size, kAttrTypeBitmap);
    if (bm_off == 0)
        return Err{ErrorCode::Corrupt};

    if (g_w_sys_rec[bm_off + 8] == 0)
    {
        u32 val = 0;
        u32 val_len = 0;
        RESULT_TRY(ResidentValue(g_w_sys_rec, rec_size, bm_off, &val, &val_len));
        if (!duetos_ntfs_bitmap_clear(g_w_sys_rec + val, val_len, record_num))
            return Err{ErrorCode::Corrupt};
        if (check_only)
            return {};
        return WriteMftRecordInternal(v, kMftRecordMft, g_w_sys_rec);
    }

    DataLocation bm_loc{};
    const u32 bpc = u32(v.bytes_per_sector) * u32(v.sectors_per_cluster);
    RESULT_TRY(DecodeRunlist(g_w_sys_rec, rec_size, bm_off, bpc, bm_loc.runs, kMaxDataRuns, &bm_loc.run_count,
                             &bm_loc.size_bytes));
    const u64 data_sz = LoadLe64(g_w_sys_rec + bm_off + 0x30);
    if (data_sz != 0 && data_sz < bm_loc.size_bytes)
        bm_loc.size_bytes = data_sz;
    if (record_num / 8ull >= bm_loc.size_bytes)
        return Err{ErrorCode::Corrupt};
    if (check_only)
        return {};
    return FlipBitmapRange(v, bm_loc, record_num, 1, false);
}

// ---------------------------------------------------------------------------
// Path parsing & cycle checks.
// ---------------------------------------------------------------------------

// `*out_parent_sequence` is the sequence the parent's own directory entry holds
// (kAnySequence for the root); the caller passes it on to the parent's readers.
Result<void> SplitParentPath(const Volume& v, const char* path, u64* out_parent_mft, u32* out_parent_sequence,
                             char* out_leaf, u32 leaf_cap)
{
    if (path == nullptr || out_parent_mft == nullptr || out_parent_sequence == nullptr || out_leaf == nullptr ||
        leaf_cap < 2)
        return Err{ErrorCode::InvalidArgument};
    const char* p = path;
    while (*p == '/')
        ++p;
    if (*p == '\0')
        return Err{ErrorCode::PermissionDenied}; // bare "/" cannot be created/deleted/renamed

    u64 cur_dir = kMftRecordRoot;
    u32 cur_sequence = kAnySequence;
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

        if (*p == '\0')
        {
            if (ci + 1 > leaf_cap)
                return Err{ErrorCode::InvalidArgument};
            ByteCopy(out_leaf, comp, ci + 1);
            *out_parent_mft = cur_dir;
            *out_parent_sequence = cur_sequence;
            return {};
        }

        DirEntry sub{};
        RESULT_TRY(NtfsFindInDir(v, cur_dir, comp, &sub, cur_sequence));
        if (!sub.is_directory)
            return Err{ErrorCode::NotFound};
        cur_dir = sub.mft_reference;
        cur_sequence = sub.sequence;
    }
    return Err{ErrorCode::InvalidArgument};
}

// `rec` holds the directory that `sequence` names.
bool IsLiveDirectory(const Volume& v, const u8* rec, u64 record_num, u32 sequence)
{
    return RecordIsLive(v, rec, record_num, sequence) && (LoadLe16(rec + 0x16) & 0x0002u) != 0;
}

Result<bool> IsDescendantOrSelfDir(const Volume& v, u64 candidate_dir, u64 ancestor_dir)
{
    u64 cur = candidate_dir;
    for (u32 depth = 0; depth < kMaxDirDepth; ++depth)
    {
        if (cur == ancestor_dir)
            return true;
        if (cur == kMftRecordRoot)
            return false;
        RESULT_TRY(NtfsReadMftRecord(v, cur, g_w_aux_rec));
        u32 val = 0;
        u32 val_len = 0;
        RESULT_TRY(ResidentValue(g_w_aux_rec, v.mft_record_size,
                                 FindAttribute(g_w_aux_rec, v.mft_record_size, kAttrTypeFileName), &val, &val_len));
        if (val_len < 0x42)
            return Err{ErrorCode::Corrupt};
        const u64 parent = LoadLe64(g_w_aux_rec + val) & 0x0000FFFFFFFFFFFFull;
        if (parent == cur)
            break;
        cur = parent;
    }
    return Err{ErrorCode::Corrupt};
}

// ---------------------------------------------------------------------------
// `$I30` directory index helpers (resident `$INDEX_ROOT` + `$INDEX_ALLOCATION` spill).
// ---------------------------------------------------------------------------

u32 MakeIndexEntry(u8* dst, u32 cap, u64 child_ref_with_seq, u64 parent_ref_with_seq, bool is_dir, const char* name)
{
    const u32 name_units = StrLenU32(name);
    if (name_units == 0 || name_units > 127)
        return 0;
    const u32 key_len = 0x42u + name_units * 2u;
    const u32 entry_len = 0x10u + AlignUp8(key_len);
    if (entry_len > cap)
        return 0;

    ByteZero(dst, entry_len);
    StoreLe64(dst + 0x00, child_ref_with_seq);
    StoreLe16(dst + 0x08, u16(entry_len));
    StoreLe16(dst + 0x0A, u16(key_len));
    StoreLe16(dst + 0x0C, 0x0000);
    BuildFileNameValue(dst + 0x10, key_len, parent_ref_with_seq, 0, 0, is_dir ? kFileAttrDirectory : 0x20u, name,
                       u8(name_units));
    return entry_len;
}

void WriteEndSentinel(u8* dst, bool has_subnode, u64 subnode_vcn)
{
    const u16 len = has_subnode ? 0x18u : 0x10u;
    ByteZero(dst, len);
    StoreLe16(dst + 0x08, len);
    StoreLe16(dst + 0x0C, u16(kIndexEntryLast | (has_subnode ? kIndexEntryHasSubNode : 0u)));
    if (has_subnode)
        StoreLe64(dst + 0x10, subnode_vcn);
}

u64 SelfVcnForIndxBlock(u64 block_idx, u32 block_size, u32 bytes_per_cluster)
{
    const u32 vcn_unit = (block_size >= bytes_per_cluster) ? bytes_per_cluster : 512u;
    return (block_idx * block_size) / vcn_unit;
}

// Splice or remove one entry inside a contiguous `[entry_start .. list_end)`
// index-node buffer (either a resident `$INDEX_ROOT` slice or an INDX block).
// Names are compared without case for the sort order, and a volume written
// elsewhere can hold names that differ only in case, so `entry_ref`, the full
// reference in the entry the caller looked up, says which entry is meant:
//   do_remove = true:  delete the entry with exactly this name and reference.
//   do_remove = false: insert `new_entry` in order. `entry_ref` 0: any equal
//     name is AlreadyExists. Otherwise the entry with an equal name and that
//     reference is replaced (`*out_replaced`), and an equal name of another
//     file is AlreadyExists.
enum class NodeSpliceStatus
{
    Ok,
    NotFound,
    AlreadyExists,
    NoRoom,
    Corrupt,
};

struct ResidentIndexRootLayout
{
    u32 attr_len;
    u16 val_off;
    u32 val_len;
    u32 entry_start; // offset within $INDEX_ROOT value (0x10 + entries_off)
    u32 list_end;    // offset within $INDEX_ROOT value (0x10 + index_used)
    u32 blk_size;
};

// Overflow-safe validation of a resident `$INDEX_ROOT` attribute and its
// embedded index node header before any caller reads `blk_size`, copies
// entries, or splices nodes (gm:s24:00, gm:s24:01, gm:s24:02).
bool ValidateResidentIndexRoot(const u8* rec, u32 rec_size, u32 ir_off, ResidentIndexRootLayout* out)
{
    if (rec == nullptr || out == nullptr || ir_off == 0 || ir_off + 0x18u > rec_size)
        return false;
    if (rec[ir_off + 8] != 0)
        return false;
    const u32 attr_len = LoadLe32(rec + ir_off + 4);
    if (attr_len < 0x18u || u64(ir_off) + attr_len > rec_size)
        return false;
    const u32 val_len = LoadLe32(rec + ir_off + 0x10);
    const u16 val_off = LoadLe16(rec + ir_off + 0x14);
    if (val_off < 0x18u || val_len < 0x20u || u64(val_off) + val_len > attr_len ||
        u64(ir_off) + val_off + val_len > rec_size)
        return false;
    const u32 ir_val = ir_off + val_off;
    const u32 entries_off = LoadLe32(rec + ir_val + 0x10 + 0x00);
    const u32 index_used = LoadLe32(rec + ir_val + 0x10 + 0x04);
    const u64 e64 = 0x10ull + u64(entries_off);
    const u64 end64 = 0x10ull + u64(index_used);
    if (e64 < 0x20ull || e64 > end64 || end64 > u64(val_len))
        return false;
    out->attr_len = attr_len;
    out->val_off = val_off;
    out->val_len = val_len;
    out->entry_start = u32(e64);
    out->list_end = u32(end64);
    out->blk_size = LoadLe32(rec + ir_val + 0x08);
    return true;
}

NodeSpliceStatus SpliceEntryInNodeBuf(u8* buf, u32 entry_start, u32* io_list_end, u32 max_list_end, const char* name,
                                      const u8* new_entry, u32 new_len, u64 entry_ref, bool* out_replaced,
                                      bool do_remove)
{
    if (out_replaced != nullptr)
        *out_replaced = false;
    const u32 name_len = StrLenU32(name);
    u32 list_end = *io_list_end;
    if (list_end > max_list_end || entry_start > list_end)
        return NodeSpliceStatus::Corrupt;

    u32 cur = entry_start;
    u32 target_off = list_end;
    bool found_match = false;
    u32 match_len = 0;

    while (cur <= list_end && list_end - cur >= 0x10u)
    {
        const u16 elen = LoadLe16(buf + cur + 0x08);
        const u16 klen = LoadLe16(buf + cur + 0x0A);
        const u16 eflags = LoadLe16(buf + cur + 0x0C);
        if (elen < 0x10 || u64(cur) + elen > list_end)
            return NodeSpliceStatus::Corrupt;
        if ((eflags & kIndexEntryLast) != 0)
        {
            if (target_off == list_end)
                target_off = cur;
            break;
        }
        if (klen < 0x42 || 0x10u + u32(klen) > u32(elen))
            return NodeSpliceStatus::Corrupt;
        const u32 key = cur + 0x10;
        const u8 nunits = buf[key + 0x40];
        if (0x42u + u32(nunits) * 2u > u32(klen))
            return NodeSpliceStatus::Corrupt;

        u16 aligned_units[128];
        const u32 cmp_units = (nunits < 128) ? nunits : 127;
        for (u32 i = 0; i < cmp_units; ++i)
            aligned_units[i] = LoadLe16(buf + key + 0x42 + i * 2);

        const u64 cur_ref = LoadLe64(buf + cur);
        if (do_remove)
        {
            bool same_name = nunits == name_len;
            for (u32 i = 0; same_name && i < cmp_units; ++i)
                same_name = aligned_units[i] == u16(u8(name[i]));
            if (same_name && cur_ref == entry_ref)
            {
                found_match = true;
                target_off = cur;
                match_len = elen;
                break;
            }
            cur += elen;
            continue;
        }

        i32 cmp =
            duetos_ntfs_compare_names_ascii_ci(aligned_units, cmp_units, reinterpret_cast<const u8*>(name), name_len);
        if (cmp == 0 && nunits > cmp_units)
            cmp = 1; // equal only in the part that was compared: the longer name sorts after
        if (cmp == 0)
        {
            if (entry_ref == 0 || cur_ref != entry_ref || found_match)
                return NodeSpliceStatus::AlreadyExists;
            found_match = true;
            target_off = cur;
            match_len = elen;
        }
        else if (cmp > 0)
        {
            if (!found_match)
                target_off = cur;
            break;
        }
        cur += elen;
    }

    if (target_off == list_end)
        return NodeSpliceStatus::Corrupt; // missing kIndexEntryLast sentinel

    if (do_remove)
    {
        if (!found_match)
            return NodeSpliceStatus::NotFound;
        const u32 tail_start = target_off + match_len;
        const u32 tail_bytes = list_end - tail_start;
        for (u32 i = 0; i < tail_bytes; ++i)
            buf[target_off + i] = buf[tail_start + i];
        const u32 new_end = list_end - match_len;
        ByteZero(buf + new_end, max_list_end - new_end);
        *io_list_end = new_end;
        return NodeSpliceStatus::Ok;
    }

    if (found_match)
    {
        const u32 old_len = match_len;
        if (u64(list_end - old_len) + new_len > max_list_end)
            return NodeSpliceStatus::NoRoom;
        const u32 tail_start = target_off + old_len;
        const u32 tail_bytes = list_end - tail_start;
        const u32 new_tail_start = target_off + new_len;
        if (new_tail_start < tail_start)
        {
            for (u32 i = 0; i < tail_bytes; ++i)
                buf[new_tail_start + i] = buf[tail_start + i];
        }
        else if (new_tail_start > tail_start)
        {
            for (u32 i = tail_bytes; i > 0; --i)
                buf[new_tail_start + i - 1] = buf[tail_start + i - 1];
        }
        ByteCopy(buf + target_off, new_entry, new_len);
        const u32 new_end = list_end - old_len + new_len;
        if (new_end < max_list_end)
            ByteZero(buf + new_end, max_list_end - new_end);
        *io_list_end = new_end;
        if (out_replaced != nullptr)
            *out_replaced = true;
        return NodeSpliceStatus::Ok;
    }

    if (u64(list_end) + new_len > max_list_end)
        return NodeSpliceStatus::NoRoom;
    const u32 tail_bytes = list_end - target_off;
    for (u32 i = tail_bytes; i > 0; --i)
        buf[target_off + new_len + i - 1] = buf[target_off + i - 1];
    ByteCopy(buf + target_off, new_entry, new_len);
    *io_list_end = list_end + new_len;
    return NodeSpliceStatus::Ok;
}

bool ValidateAndFixupIndxInBuf(u8* blk, u32 blk_size, u16 bps, u32* out_entry, u32* out_list_end)
{
    if (LoadLe32(blk) != kIndxRecordMagic || !ApplyUsaFixup(blk, blk_size, bps))
        return false;
    constexpr u32 kIhdr = 0x18;
    const u32 entries_off = LoadLe32(blk + kIhdr + 0x00);
    const u32 index_used = LoadLe32(blk + kIhdr + 0x04);
    const u64 e64 = u64(kIhdr) + entries_off;
    const u64 end64 = u64(kIhdr) + index_used;
    if (end64 > blk_size || e64 < kIhdr || e64 > end64)
        return false;
    *out_entry = u32(e64);
    *out_list_end = u32(end64);
    return true;
}

Result<void> StampAndWriteIndxBlock(Volume& v, const DataRun* ia_runs, u32 ia_count, u64 blk_idx, u32 blk_size,
                                    u32 list_end)
{
    constexpr u32 kIhdr = 0x18;
    StoreLe32(g_w_indx_buf + kIhdr + 0x04, list_end - kIhdr);
    StoreLe32(g_w_indx_buf + kIhdr + 0x08, blk_size - kIhdr);
    if (LoadLe64(g_w_indx_buf + 0x08) < v.journal_lsn)
        StoreLe64(g_w_indx_buf + 0x08, v.journal_lsn);
    const u16 old_usn = LoadLe16(g_w_indx_buf + 0x28);
    const u16 next_usn = (old_usn == 0 || old_usn == 0xFFFFu) ? 1u : u16(old_usn + 1u);
    if (!duetos_ntfs_stamp_usa(g_w_indx_buf, blk_size, v.bytes_per_sector, 0x28, next_usn))
        return Err{ErrorCode::Corrupt};
    return WriteRunStreamBytes(v, ia_runs, ia_count, blk_idx * blk_size, blk_size, g_w_indx_buf);
}

void InitEmptyIndxBlock(u8* blk, u32 blk_size, u16 bps, u64 self_vcn, u64 lsn, u32* out_entry_off, u32* out_list_end)
{
    ByteZero(blk, blk_size);
    StoreLe32(blk + 0x00, kIndxRecordMagic);
    constexpr u16 kUsaOff = 0x28;
    const u16 usa_count = u16(1u + (blk_size / bps));
    StoreLe16(blk + 0x04, kUsaOff);
    StoreLe16(blk + 0x06, usa_count);
    StoreLe64(blk + 0x08, lsn);
    StoreLe64(blk + 0x10, self_vcn);

    const u32 entry_abs = AlignUp8(u32(kUsaOff) + u32(usa_count) * 2u);
    constexpr u32 kIhdr = 0x18;
    StoreLe32(blk + kIhdr + 0x00, entry_abs - kIhdr);
    WriteEndSentinel(blk + entry_abs, false, 0);
    const u32 list_end = entry_abs + 0x10u;
    StoreLe32(blk + kIhdr + 0x04, list_end - kIhdr);
    StoreLe32(blk + kIhdr + 0x08, blk_size - kIhdr);
    blk[kIhdr + 0x0C] = 0; // leaf block
    *out_entry_off = entry_abs;
    *out_list_end = list_end;
}

bool CheckDirBitmapBit(const u8* bm, u32 bm_len, u64 idx)
{
    const u64 bidx = idx / 8;
    if (bidx >= bm_len)
        return false;
    return (bm[bidx] & (1u << (idx % 8))) != 0;
}

// Load directory INDX `$BITMAP` (supporting resident and small non-resident
// attributes into caller buffer `out_bm[0..max_bm]`).
Result<void> ReadDirBitmapBuf(const Volume& v, const u8* dir_rec, u8* out_bm, u32 max_bm, u32* out_len)
{
    *out_len = 0;
    const u32 rec_size = v.mft_record_size;
    const u32 bm_off = FindIndexAttribute(dir_rec, rec_size, kAttrTypeBitmap);
    if (bm_off == 0)
        return Err{ErrorCode::Corrupt};
    if (dir_rec[bm_off + 8] == 0)
    {
        u32 val = 0;
        u32 val_len = 0;
        RESULT_TRY(ResidentValue(dir_rec, rec_size, bm_off, &val, &val_len));
        if (val_len > max_bm)
            return Err{ErrorCode::Corrupt};
        ByteCopy(out_bm, dir_rec + val, val_len);
        *out_len = val_len;
        return {};
    }
    DataLocation bm_loc{};
    const u32 bpc = u32(v.bytes_per_sector) * u32(v.sectors_per_cluster);
    RESULT_TRY(DecodeRunlist(dir_rec, rec_size, bm_off, bpc, bm_loc.runs, kMaxDataRuns, &bm_loc.run_count,
                             &bm_loc.size_bytes));
    const u64 data_sz = LoadLe64(dir_rec + bm_off + 0x30);
    u64 len = (data_sz != 0 && data_sz < bm_loc.size_bytes) ? data_sz : bm_loc.size_bytes;
    if (len > max_bm)
        len = max_bm;
    RESULT_TRY(ReadRunStreamBytes(v, bm_loc.runs, bm_loc.run_count, 0, len, out_bm, true));
    *out_len = u32(len);
    return {};
}

// Spill resident `$INDEX_ROOT` into newly allocated `$INDEX_ALLOCATION` INDX
// leaf block(s) and add `new_entry`, updating `dir_rec` on success.
Result<void> SpillIndexRootToAlloc(Volume& v, u64 dir_mft, u8* dir_rec, const char* name, const u8* new_entry,
                                   u32 new_len)
{
    const u32 rec_size = v.mft_record_size;
    const u16 bps = v.bytes_per_sector;
    const u32 bpc = u32(bps) * u32(v.sectors_per_cluster);
    const u32 ir_off = FindIndexAttribute(dir_rec, rec_size, kAttrTypeIndexRoot);
    ResidentIndexRootLayout ir{};
    if (!ValidateResidentIndexRoot(dir_rec, rec_size, ir_off, &ir))
        return Err{ErrorCode::Corrupt};

    u32 blk_size = ir.blk_size;
    if (!IsPowerOfTwoU32(blk_size) || blk_size < bps || blk_size > kMaxIndexBlockSize)
        blk_size = (v.index_block_size >= bps && v.index_block_size <= kMaxIndexBlockSize) ? v.index_block_size : 1024u;

    const u32 old_start = ir_off + ir.val_off + ir.entry_start;
    const u32 old_span = ir.list_end - ir.entry_start; // includes sentinel

    const u64 min_alloc_bytes = (blk_size >= bpc) ? blk_size : bpc;
    const u64 alloc_clusters = min_alloc_bytes / bpc;
    DataRun ia_runs[kMaxIndexRuns];
    u32 ia_count = 0;
    RESULT_TRY(AllocClusters(v, alloc_clusters, ia_runs, kMaxIndexRuns, &ia_count));

    u32 blk0_entry = 0;
    u32 blk0_end = 0;
    InitEmptyIndxBlock(g_w_indx_buf, blk_size, bps, SelfVcnForIndxBlock(0, blk_size, bpc), v.journal_lsn, &blk0_entry,
                       &blk0_end);

    u32 need_blocks = 1;
    if (u64(blk0_entry) + old_span + new_len <= blk_size)
    {
        ByteCopy(g_w_indx_buf + blk0_entry, dir_rec + old_start, old_span);
        blk0_end = blk0_entry + old_span;
        if (SpliceEntryInNodeBuf(g_w_indx_buf, blk0_entry, &blk0_end, blk_size, name, new_entry, new_len, 0, nullptr,
                                 false) != NodeSpliceStatus::Ok)
        {
            (void)FreeClusterRuns(v, ia_runs, ia_count);
            return Err{ErrorCode::Corrupt};
        }
        auto wr0 = StampAndWriteIndxBlock(v, ia_runs, ia_count, 0, blk_size, blk0_end);
        if (!wr0)
        {
            (void)FreeClusterRuns(v, ia_runs, ia_count);
            return wr0;
        }
    }
    else
    {
        // Existing entries fill block 0 -> place existing into block 0, new into block 1.
        if (u64(blk0_entry) + old_span > blk_size)
        {
            (void)FreeClusterRuns(v, ia_runs, ia_count);
            return Err{ErrorCode::Corrupt};
        }
        ByteCopy(g_w_indx_buf + blk0_entry, dir_rec + old_start, old_span);
        blk0_end = blk0_entry + old_span;
        need_blocks = 2;
        if (u64(need_blocks) * blk_size > alloc_clusters * bpc)
        {
            DataRun extra_runs[kMaxIndexRuns];
            u32 extra_cnt = 0;
            auto ex = AllocClusters(v, alloc_clusters, extra_runs, kMaxIndexRuns, &extra_cnt);
            if (!ex)
            {
                (void)FreeClusterRuns(v, ia_runs, ia_count);
                return ex;
            }
            for (u32 i = 0; i < extra_cnt && ia_count < kMaxIndexRuns; ++i)
                ia_runs[ia_count++] = extra_runs[i];
        }
        auto wr0 = StampAndWriteIndxBlock(v, ia_runs, ia_count, 0, blk_size, blk0_end);
        if (!wr0)
        {
            (void)FreeClusterRuns(v, ia_runs, ia_count);
            return wr0;
        }
        u32 blk1_entry = 0;
        u32 blk1_end = 0;
        InitEmptyIndxBlock(g_w_indx_buf, blk_size, bps, SelfVcnForIndxBlock(1, blk_size, bpc), v.journal_lsn,
                           &blk1_entry, &blk1_end);
        if (SpliceEntryInNodeBuf(g_w_indx_buf, blk1_entry, &blk1_end, blk_size, name, new_entry, new_len, 0, nullptr,
                                 false) != NodeSpliceStatus::Ok)
        {
            (void)FreeClusterRuns(v, ia_runs, ia_count);
            return Err{ErrorCode::Corrupt};
        }
        auto wr1 = StampAndWriteIndxBlock(v, ia_runs, ia_count, 1, blk_size, blk1_end);
        if (!wr1)
        {
            (void)FreeClusterRuns(v, ia_runs, ia_count);
            return wr1;
        }
    }

    // Rewrite resident $INDEX_ROOT as large-index root pointing at sub-node VCN 0.
    u8 ir_val_buf[0x38];
    ByteZero(ir_val_buf, sizeof(ir_val_buf));
    StoreLe32(ir_val_buf + 0x00, kAttrTypeFileName);
    StoreLe32(ir_val_buf + 0x04, 1);
    StoreLe32(ir_val_buf + 0x08, blk_size);
    ir_val_buf[0x0C] = u8(EncodeSizeAsBpbByte(blk_size, bpc));
    StoreLe32(ir_val_buf + 0x10, 0x10);
    StoreLe32(ir_val_buf + 0x14, 0x28);
    StoreLe32(ir_val_buf + 0x18, 0x28);
    ir_val_buf[0x1C] = 1; // large index
    WriteEndSentinel(ir_val_buf + 0x20, true, 0);

    u8 attr_tmp[512];
    const u32 new_ir_len =
        BuildResidentAttr(attr_tmp, sizeof(attr_tmp), kAttrTypeIndexRoot, "$I30", ir_val_buf, 0x38, nullptr);
    auto up_ir = UpsertAttribute(dir_rec, rec_size, kAttrTypeIndexRoot, "$I30", attr_tmp, new_ir_len);
    if (!up_ir)
    {
        (void)FreeClusterRuns(v, ia_runs, ia_count);
        return up_ir;
    }

    u64 ia_total_clusters = 0;
    for (u32 i = 0; i < ia_count; ++i)
        ia_total_clusters += ia_runs[i].clusters;
    const u64 ia_bytes = ia_total_clusters * bpc;
    auto ia_attr = BuildNonResidentAttr(attr_tmp, sizeof(attr_tmp), kAttrTypeIndexAlloc, "$I30", ia_runs, ia_count,
                                        ia_bytes, ia_bytes, ia_bytes);
    if (!ia_attr || !UpsertAttribute(dir_rec, rec_size, kAttrTypeIndexAlloc, "$I30", attr_tmp, ia_attr.value()))
    {
        (void)FreeClusterRuns(v, ia_runs, ia_count);
        return Err{ErrorCode::BufferTooSmall};
    }

    u8 bm_init[8] = {};
    bm_init[0] = (need_blocks == 2) ? 0x03u : 0x01u;
    const u32 bm_len = BuildResidentAttr(attr_tmp, sizeof(attr_tmp), kAttrTypeBitmap, "$I30", bm_init, 8, nullptr);
    if (bm_len == 0 || !UpsertAttribute(dir_rec, rec_size, kAttrTypeBitmap, "$I30", attr_tmp, bm_len))
    {
        (void)FreeClusterRuns(v, ia_runs, ia_count);
        return Err{ErrorCode::BufferTooSmall};
    }

    auto wr_dir = WriteMftRecordInternal(v, dir_mft, dir_rec);
    if (!wr_dir)
    {
        (void)FreeClusterRuns(v, ia_runs, ia_count);
        return wr_dir;
    }
    return {};
}

// Insert one entry into `dir_mft` directory. `replace_ref` != 0: replace the
// entry that has an equal name and this full reference (see SpliceEntryInNodeBuf).
Result<void> IndexInsertEntry(Volume& v, u64 dir_mft, u64 child_ref_with_seq, bool is_dir, const char* name,
                              u64 replace_ref, bool* out_replaced)
{
    if (out_replaced != nullptr)
        *out_replaced = false;

    RESULT_TRY(NtfsReadMftRecord(v, dir_mft, g_w_parent_rec));
    const u32 rec_size = v.mft_record_size;
    const u16 bps = v.bytes_per_sector;
    const u32 bpc = u32(bps) * u32(v.sectors_per_cluster);
    const u16 parent_seq = LoadLe16(g_w_parent_rec + 0x10);
    const u64 parent_ref_seq = dir_mft | (u64(parent_seq ? parent_seq : 1u) << 48);

    u8 new_entry[320];
    const u32 new_len = MakeIndexEntry(new_entry, sizeof(new_entry), child_ref_with_seq, parent_ref_seq, is_dir, name);
    if (new_len == 0)
        return Err{ErrorCode::InvalidArgument};

    const u32 ia_off = FindIndexAttribute(g_w_parent_rec, rec_size, kAttrTypeIndexAlloc);
    if (ia_off == 0)
    {
        // Resident `$INDEX_ROOT` only.
        const u32 ir_off = FindIndexAttribute(g_w_parent_rec, rec_size, kAttrTypeIndexRoot);
        ResidentIndexRootLayout ir{};
        if (!ValidateResidentIndexRoot(g_w_parent_rec, rec_size, ir_off, &ir))
            return Err{ErrorCode::Corrupt};

        // Check if resident $INDEX_ROOT can grow inside MFT record.
        u8 ir_buf[kMaxMftRecordSize];
        ByteZero(ir_buf, sizeof(ir_buf));
        ByteCopy(ir_buf, g_w_parent_rec + ir_off + ir.val_off, ir.val_len);
        const u32 entry_start = ir.entry_start;
        u32 list_end = ir.list_end;

        bool found_unused = false;
        u32 old_attr = 0;
        u32 old_len_unused = 0;
        u32 ins_unused = 0;
        u32 rec_end_off = 0;
        if (!LocateAttributes(g_w_parent_rec, rec_size, kAttrTypeIndexRoot, "$I30", &found_unused, &old_attr,
                              &old_len_unused, &ins_unused, &rec_end_off))
            return Err{ErrorCode::Corrupt};
        const u32 room_left = (rec_size > rec_end_off + 4u) ? (rec_size - rec_end_off - 4u) : 0u;
        const u64 aligned_val_end = AlignUp8(u32(ir.val_off) + ir.val_len);
        const u64 max_ir_val64 = (aligned_val_end >= ir.val_off) ? (aligned_val_end - ir.val_off + room_left) : 0ull;
        const u32 max_ir_val =
            (max_ir_val64 < sizeof(ir_buf)) ? static_cast<u32>(max_ir_val64) : static_cast<u32>(sizeof(ir_buf));

        bool replaced = false;
        const NodeSpliceStatus st = SpliceEntryInNodeBuf(ir_buf, entry_start, &list_end, max_ir_val, name, new_entry,
                                                         new_len, replace_ref, &replaced, false);
        if (st == NodeSpliceStatus::AlreadyExists)
            return Err{ErrorCode::AlreadyExists};
        if (st == NodeSpliceStatus::Corrupt)
            return Err{ErrorCode::Corrupt};
        if (st == NodeSpliceStatus::Ok)
        {
            StoreLe32(ir_buf + 0x10 + 0x04, list_end - 0x10u);
            StoreLe32(ir_buf + 0x10 + 0x08, list_end - 0x10u);
            u8 attr_tmp[kMaxMftRecordSize];
            const u32 attr_len =
                BuildResidentAttr(attr_tmp, sizeof(attr_tmp), kAttrTypeIndexRoot, "$I30", ir_buf, list_end, nullptr);
            if (attr_len != 0 &&
                UpsertAttribute(g_w_parent_rec, rec_size, kAttrTypeIndexRoot, "$I30", attr_tmp, attr_len))
            {
                RESULT_TRY(WriteMftRecordInternal(v, dir_mft, g_w_parent_rec));
                if (out_replaced != nullptr)
                    *out_replaced = replaced;
                return {};
            }
            // Fall through to INDX spill if UpsertAttribute hit alignment edge.
        }
        return SpillIndexRootToAlloc(v, dir_mft, g_w_parent_rec, name, new_entry, new_len);
    }

    // Large directory with `$INDEX_ALLOCATION` INDX leaf blocks.
    const u32 ir_off = FindIndexAttribute(g_w_parent_rec, rec_size, kAttrTypeIndexRoot);
    ResidentIndexRootLayout ir{};
    if (!ValidateResidentIndexRoot(g_w_parent_rec, rec_size, ir_off, &ir))
        return Err{ErrorCode::Corrupt};
    const u32 blk_size = ir.blk_size;
    if (!IsPowerOfTwoU32(blk_size) || blk_size < bps || blk_size > kMaxIndexBlockSize)
        return Err{ErrorCode::Corrupt};

    DataRun ia_runs[kMaxIndexRuns];
    u32 ia_count = 0;
    u64 ia_total_bytes = 0;
    RESULT_TRY(
        DecodeRunlist(g_w_parent_rec, rec_size, ia_off, bpc, ia_runs, kMaxIndexRuns, &ia_count, &ia_total_bytes));

    u8 dir_bm[kMaxIndexBitmapBytes];
    u32 dir_bm_len = 0;
    RESULT_TRY(ReadDirBitmapBuf(v, g_w_parent_rec, dir_bm, sizeof(dir_bm), &dir_bm_len));

    const u64 total_blocks64 = ia_total_bytes / blk_size;
    const u32 total_blocks = (total_blocks64 > kMaxIndexBlocks) ? kMaxIndexBlocks : u32(total_blocks64);

    // Phase 1: check all active blocks for duplicate name (or replace in-place),
    // and remember the lowest-index active block that has spare room.
    u32 first_room_blk = kMaxIndexBlocks;
    for (u32 b = 0; b < total_blocks; ++b)
    {
        if (!CheckDirBitmapBit(dir_bm, dir_bm_len, b))
            continue;
        RESULT_TRY(ReadRunStreamBytes(v, ia_runs, ia_count, u64(b) * blk_size, blk_size, g_w_indx_buf, false));
        u32 b_entry = 0;
        u32 b_end = 0;
        if (!ValidateAndFixupIndxInBuf(g_w_indx_buf, blk_size, bps, &b_entry, &b_end))
            return Err{ErrorCode::Corrupt};
        if (first_room_blk == kMaxIndexBlocks && b_end + new_len <= blk_size)
            first_room_blk = b;

        bool replaced = false;
        const NodeSpliceStatus st = SpliceEntryInNodeBuf(g_w_indx_buf, b_entry, &b_end, blk_size, name, new_entry,
                                                         new_len, replace_ref, &replaced, false);
        if (st == NodeSpliceStatus::AlreadyExists)
            return Err{ErrorCode::AlreadyExists};
        if (st == NodeSpliceStatus::Corrupt)
            return Err{ErrorCode::Corrupt};
        if (st == NodeSpliceStatus::Ok && replaced)
        {
            RESULT_TRY(StampAndWriteIndxBlock(v, ia_runs, ia_count, b, blk_size, b_end));
            if (out_replaced != nullptr)
                *out_replaced = true;
            return {};
        }
    }

    // Phase 2a: insert into `first_room_blk` if one already has space.
    if (first_room_blk < kMaxIndexBlocks)
    {
        RESULT_TRY(
            ReadRunStreamBytes(v, ia_runs, ia_count, u64(first_room_blk) * blk_size, blk_size, g_w_indx_buf, false));
        u32 b_entry = 0;
        u32 b_end = 0;
        if (!ValidateAndFixupIndxInBuf(g_w_indx_buf, blk_size, bps, &b_entry, &b_end))
            return Err{ErrorCode::Corrupt};
        if (SpliceEntryInNodeBuf(g_w_indx_buf, b_entry, &b_end, blk_size, name, new_entry, new_len, 0, nullptr,
                                 false) != NodeSpliceStatus::Ok)
            return Err{ErrorCode::Corrupt};
        return StampAndWriteIndxBlock(v, ia_runs, ia_count, first_room_blk, blk_size, b_end);
    }

    // Phase 2b: reuse a cleared INDX slot within existing `$INDEX_ALLOCATION`,
    // or allocate new cluster(s) to grow `$INDEX_ALLOCATION` by 1+ INDX block.
    u32 target_blk = total_blocks;
    for (u32 b = 0; b < total_blocks; ++b)
    {
        if (!CheckDirBitmapBit(dir_bm, dir_bm_len, b))
        {
            target_blk = b;
            break;
        }
    }

    DataRun alloc_extra[kMaxIndexRuns];
    u32 alloc_extra_cnt = 0;
    if (target_blk >= total_blocks)
    {
        if (target_blk >= kMaxIndexBlocks)
            return Err{ErrorCode::OutOfMemory};
        const u64 min_bytes = (blk_size >= bpc) ? blk_size : bpc;
        const u64 need_clusters = min_bytes / bpc;
        RESULT_TRY(AllocClusters(v, need_clusters, alloc_extra, kMaxIndexRuns, &alloc_extra_cnt));
        for (u32 i = 0; i < alloc_extra_cnt; ++i)
        {
            if (ia_count > 0 && ia_runs[ia_count - 1].lcn + ia_runs[ia_count - 1].clusters == alloc_extra[i].lcn)
            {
                ia_runs[ia_count - 1].clusters += alloc_extra[i].clusters;
            }
            else if (ia_count < kMaxIndexRuns)
            {
                ia_runs[ia_count++] = alloc_extra[i];
            }
            else
            {
                (void)FreeClusterRuns(v, alloc_extra, alloc_extra_cnt);
                return Err{ErrorCode::OutOfMemory};
            }
        }
    }

    u32 b_entry = 0;
    u32 b_end = 0;
    InitEmptyIndxBlock(g_w_indx_buf, blk_size, bps, SelfVcnForIndxBlock(target_blk, blk_size, bpc), v.journal_lsn,
                       &b_entry, &b_end);
    if (SpliceEntryInNodeBuf(g_w_indx_buf, b_entry, &b_end, blk_size, name, new_entry, new_len, 0, nullptr, false) !=
        NodeSpliceStatus::Ok)
    {
        (void)FreeClusterRuns(v, alloc_extra, alloc_extra_cnt);
        return Err{ErrorCode::Corrupt};
    }
    auto wr_blk = StampAndWriteIndxBlock(v, ia_runs, ia_count, target_blk, blk_size, b_end);
    if (!wr_blk)
    {
        (void)FreeClusterRuns(v, alloc_extra, alloc_extra_cnt);
        return wr_blk;
    }

    const u32 need_bm_bytes = AlignUp8(u32((target_blk / 8u) + 1u));
    const u32 final_bm_len = (dir_bm_len > need_bm_bytes) ? dir_bm_len : need_bm_bytes;
    if (final_bm_len > sizeof(dir_bm))
    {
        (void)FreeClusterRuns(v, alloc_extra, alloc_extra_cnt);
        return Err{ErrorCode::OutOfMemory};
    }
    if (final_bm_len > dir_bm_len)
        ByteZero(dir_bm + dir_bm_len, final_bm_len - dir_bm_len);
    (void)duetos_ntfs_bitmap_set(dir_bm, final_bm_len, target_blk);

    u8 attr_tmp[512];
    if (alloc_extra_cnt > 0)
    {
        u64 tot_cl = 0;
        for (u32 i = 0; i < ia_count; ++i)
            tot_cl += ia_runs[i].clusters;
        const u64 ia_sz = tot_cl * bpc;
        auto ia_res = BuildNonResidentAttr(attr_tmp, sizeof(attr_tmp), kAttrTypeIndexAlloc, "$I30", ia_runs, ia_count,
                                           ia_sz, ia_sz, ia_sz);
        if (!ia_res ||
            !UpsertAttribute(g_w_parent_rec, rec_size, kAttrTypeIndexAlloc, "$I30", attr_tmp, ia_res.value()))
        {
            (void)FreeClusterRuns(v, alloc_extra, alloc_extra_cnt);
            return Err{ErrorCode::BufferTooSmall};
        }
    }

    const u32 bm_attr_off = FindIndexAttribute(g_w_parent_rec, rec_size, kAttrTypeBitmap);
    if (bm_attr_off != 0 && g_w_parent_rec[bm_attr_off + 8] == 1)
    {
        DataLocation bm_loc{};
        u64 bm_tot = 0;
        auto dec = DecodeRunlist(g_w_parent_rec, rec_size, bm_attr_off, bpc, bm_loc.runs, kMaxDataRuns,
                                 &bm_loc.run_count, &bm_tot);
        if (!dec || !WriteRunStreamBytes(v, bm_loc.runs, bm_loc.run_count, 0, final_bm_len, dir_bm))
        {
            (void)FreeClusterRuns(v, alloc_extra, alloc_extra_cnt);
            return Err{ErrorCode::IoError};
        }
        return WriteMftRecordInternal(v, dir_mft, g_w_parent_rec);
    }

    const u32 bm_len =
        BuildResidentAttr(attr_tmp, sizeof(attr_tmp), kAttrTypeBitmap, "$I30", dir_bm, final_bm_len, nullptr);
    if (bm_len == 0 || !UpsertAttribute(g_w_parent_rec, rec_size, kAttrTypeBitmap, "$I30", attr_tmp, bm_len))
    {
        (void)FreeClusterRuns(v, alloc_extra, alloc_extra_cnt);
        return Err{ErrorCode::BufferTooSmall};
    }

    auto wr_dir = WriteMftRecordInternal(v, dir_mft, g_w_parent_rec);
    if (!wr_dir)
    {
        (void)FreeClusterRuns(v, alloc_extra, alloc_extra_cnt);
        return wr_dir;
    }
    return {};
}

// Remove the entry of `dir_mft` that has exactly this name and full reference.
Result<void> IndexRemoveEntry(Volume& v, u64 dir_mft, const char* name, u64 entry_ref)
{
    RESULT_TRY(NtfsReadMftRecord(v, dir_mft, g_w_parent_rec));
    const u32 rec_size = v.mft_record_size;
    const u16 bps = v.bytes_per_sector;
    const u32 bpc = u32(bps) * u32(v.sectors_per_cluster);

    const u32 ir_off = FindIndexAttribute(g_w_parent_rec, rec_size, kAttrTypeIndexRoot);
    ResidentIndexRootLayout ir{};
    if (!ValidateResidentIndexRoot(g_w_parent_rec, rec_size, ir_off, &ir))
        return Err{ErrorCode::Corrupt};

    u8 ir_buf[kMaxMftRecordSize];
    ByteZero(ir_buf, sizeof(ir_buf));
    ByteCopy(ir_buf, g_w_parent_rec + ir_off + ir.val_off, ir.val_len);
    const u32 entry_start = ir.entry_start;
    u32 list_end = ir.list_end;
    const NodeSpliceStatus ir_st =
        SpliceEntryInNodeBuf(ir_buf, entry_start, &list_end, ir.val_len, name, nullptr, 0, entry_ref, nullptr, true);
    if (ir_st == NodeSpliceStatus::Corrupt)
        return Err{ErrorCode::Corrupt};
    if (ir_st == NodeSpliceStatus::Ok)
    {
        StoreLe32(ir_buf + 0x10 + 0x04, list_end - 0x10u);
        StoreLe32(ir_buf + 0x10 + 0x08, list_end - 0x10u);
        u8 attr_tmp[kMaxMftRecordSize];
        const u32 new_ir_len =
            BuildResidentAttr(attr_tmp, sizeof(attr_tmp), kAttrTypeIndexRoot, "$I30", ir_buf, list_end, nullptr);
        if (new_ir_len == 0)
            return Err{ErrorCode::Corrupt};
        RESULT_TRY(UpsertAttribute(g_w_parent_rec, rec_size, kAttrTypeIndexRoot, "$I30", attr_tmp, new_ir_len));
        return WriteMftRecordInternal(v, dir_mft, g_w_parent_rec);
    }

    const u32 ia_off = FindIndexAttribute(g_w_parent_rec, rec_size, kAttrTypeIndexAlloc);
    if (ia_off == 0)
        return Err{ErrorCode::NotFound};

    const u32 blk_size = LoadLe32(ir_buf + 0x08);
    if (!IsPowerOfTwoU32(blk_size) || blk_size < bps || blk_size > kMaxIndexBlockSize)
        return Err{ErrorCode::Corrupt};

    DataRun ia_runs[kMaxIndexRuns];
    u32 ia_count = 0;
    u64 ia_total_bytes = 0;
    RESULT_TRY(
        DecodeRunlist(g_w_parent_rec, rec_size, ia_off, bpc, ia_runs, kMaxIndexRuns, &ia_count, &ia_total_bytes));

    u8 dir_bm[kMaxIndexBitmapBytes];
    u32 dir_bm_len = 0;
    RESULT_TRY(ReadDirBitmapBuf(v, g_w_parent_rec, dir_bm, sizeof(dir_bm), &dir_bm_len));

    const u64 total_blocks64 = ia_total_bytes / blk_size;
    const u32 total_blocks = (total_blocks64 > kMaxIndexBlocks) ? kMaxIndexBlocks : u32(total_blocks64);

    for (u32 b = 0; b < total_blocks; ++b)
    {
        if (!CheckDirBitmapBit(dir_bm, dir_bm_len, b))
            continue;
        RESULT_TRY(ReadRunStreamBytes(v, ia_runs, ia_count, u64(b) * blk_size, blk_size, g_w_indx_buf, false));
        u32 b_entry = 0;
        u32 b_end = 0;
        if (!ValidateAndFixupIndxInBuf(g_w_indx_buf, blk_size, bps, &b_entry, &b_end))
            return Err{ErrorCode::Corrupt};
        const NodeSpliceStatus st =
            SpliceEntryInNodeBuf(g_w_indx_buf, b_entry, &b_end, blk_size, name, nullptr, 0, entry_ref, nullptr, true);
        if (st == NodeSpliceStatus::NotFound)
            continue;
        if (st != NodeSpliceStatus::Ok)
            return Err{ErrorCode::Corrupt};

        RESULT_TRY(StampAndWriteIndxBlock(v, ia_runs, ia_count, b, blk_size, b_end));

        // Keep INDX block 0 allocated while `$INDEX_ALLOCATION` exists so root
        // subnode VCN 0 stays valid before Phase 3 traversal; clear blocks > 0
        // when empty.
        if (b > 0 && b_end == b_entry + 0x10u)
        {
            if (duetos_ntfs_bitmap_clear(dir_bm, dir_bm_len, b))
            {
                const u32 bm_attr_off = FindIndexAttribute(g_w_parent_rec, rec_size, kAttrTypeBitmap);
                if (bm_attr_off != 0 && bm_attr_off + 0x18u <= rec_size && g_w_parent_rec[bm_attr_off + 8] == 0)
                {
                    const u32 bm_alen = LoadLe32(g_w_parent_rec + bm_attr_off + 4);
                    const u16 bvo = LoadLe16(g_w_parent_rec + bm_attr_off + 0x14);
                    if (bm_alen < 0x18u || u64(bm_attr_off) + bm_alen > rec_size || bvo < 0x18u ||
                        u64(bvo) + dir_bm_len > bm_alen || u64(bm_attr_off) + bvo + dir_bm_len > rec_size)
                        return Err{ErrorCode::Corrupt};
                    ByteCopy(g_w_parent_rec + bm_attr_off + bvo, dir_bm, dir_bm_len);
                    RESULT_TRY(WriteMftRecordInternal(v, dir_mft, g_w_parent_rec));
                }
                else if (bm_attr_off != 0 && g_w_parent_rec[bm_attr_off + 8] == 1)
                {
                    DataLocation bm_loc{};
                    u64 bm_tot = 0;
                    RESULT_TRY(DecodeRunlist(g_w_parent_rec, rec_size, bm_attr_off, bpc, bm_loc.runs, kMaxDataRuns,
                                             &bm_loc.run_count, &bm_tot));
                    RESULT_TRY(WriteRunStreamBytes(v, bm_loc.runs, bm_loc.run_count, 0, dir_bm_len, dir_bm));
                }
            }
        }
        return {};
    }
    return Err{ErrorCode::NotFound};
}

// ---------------------------------------------------------------------------
// Data resize / write helpers shared by NtfsWriteFile & NtfsTruncateFile.
// ---------------------------------------------------------------------------

Result<void> UpdateResidentData(Volume& v, u64 mft_ref, u8* rec, const u8* new_bytes, u64 new_size)
{
    u8 attr_tmp[kMaxMftRecordSize];
    const u32 attr_len =
        BuildResidentAttr(attr_tmp, sizeof(attr_tmp), kAttrTypeData, nullptr, new_bytes, u32(new_size), nullptr);
    if (attr_len == 0)
        return Err{ErrorCode::BufferTooSmall};
    RESULT_TRY(UpsertAttribute(rec, v.mft_record_size, kAttrTypeData, nullptr, attr_tmp, attr_len));
    CommitJournalEntry(v, kJournalOpWrite, mft_ref, 0);
    return WriteMftRecordInternal(v, mft_ref, rec);
}

u64 MaxResidentDataCapacity(const u8* rec, u32 rec_size)
{
    bool found = false;
    u32 old_off = 0;
    u32 old_len = 0;
    u32 ins_off = 0;
    u32 end_off = 0;
    if (!LocateAttributes(rec, rec_size, kAttrTypeData, nullptr, &found, &old_off, &old_len, &ins_off, &end_off))
        return 0;
    const u32 without_data = found ? (end_off - old_len) : end_off;
    // Need: without_data + 0x18 (resident header) + payload + 4 (kAttrTypeEnd).
    if (without_data + 0x18u + 4u >= rec_size)
        return 0;
    const u32 avail_aligned = (rec_size - 4u - without_data - 0x18u) & ~7u;
    return avail_aligned;
}

// Call `fn(runs, count)` for every runlist that record `rec` owns clusters
// through: file data, directory blocks and the bitmap of directory blocks. A
// runlist that does not decode is skipped; its clusters stay allocated.
template <typename Fn> Result<void> ForEachOwnedRunlist(const Volume& v, const u8* rec, Fn fn)
{
    const u32 rec_size = v.mft_record_size;
    const u32 bpc = u32(v.bytes_per_sector) * u32(v.sectors_per_cluster);

    DataLocation data{};
    if (NtfsResolveData(v, rec, &data) && data.valid && !data.resident && data.run_count > 0)
        RESULT_TRY(fn(data.runs, data.run_count));

    constexpr u32 kDirectoryTypes[] = {kAttrTypeIndexAlloc, kAttrTypeBitmap};
    for (const u32 type : kDirectoryTypes)
    {
        const u32 off = FindIndexAttribute(rec, rec_size, type);
        if (off == 0 || rec[off + 8] != 1)
            continue;
        DataRun runs[kMaxIndexRuns];
        u32 count = 0;
        u64 total_bytes = 0;
        if (DecodeRunlist(rec, rec_size, off, bpc, runs, kMaxIndexRuns, &count, &total_bytes))
            RESULT_TRY(fn(runs, count));
    }
    return {};
}

// Whether FreeRecordResources can do its work on `rec`: asked before the
// directory entry goes, so that a damaged volume is refused unchanged.
Result<void> RequireFreeable(Volume& v, u64 mft_ref, const u8* rec)
{
    RESULT_TRY(RequireSingleName(rec));
    RESULT_TRY(FreeMftRecordSlot(v, mft_ref, /*check_only=*/true));
    DataLocation bm_loc{};
    u64 total_clusters = 0;
    RESULT_TRY(LoadClusterBitmapData(v, &bm_loc, &total_clusters));
    u64 clusters = 0;
    return ForEachOwnedRunlist(v, rec, [&](const DataRun* runs, u32 count)
                               { return CountRunClusters(runs, count, total_clusters, &clusters); });
}

// Free the record and its clusters. The record is written first, not in use and
// with a new sequence number: from then on no handle or stale directory entry
// reaches the clusters, whatever happens to them. If that write fails the
// clusters stay allocated.
Result<void> FreeRecordResources(Volume& v, u64 mft_ref, u8* rec)
{
    StoreLe16(rec + 0x16, u16(LoadLe16(rec + 0x16) & ~1u));
    StoreLe16(rec + 0x10, NextSequence(LoadLe16(rec + 0x10)));
    RESULT_TRY(WriteMftRecordInternal(v, mft_ref, rec));
    RESULT_TRY(
        ForEachOwnedRunlist(v, rec, [&](const DataRun* runs, u32 count) { return FreeClusterRuns(v, runs, count); }));
    return FreeMftRecordSlot(v, mft_ref);
}

// Coalesce `runs` with `extra_runs`, returning error if exceeding `kMaxDataRuns`.
Result<void> AppendCoalescedRuns(DataRun* dst, u32* io_count, u32 max_runs, const DataRun* extra, u32 extra_count)
{
    for (u32 i = 0; i < extra_count; ++i)
    {
        if (*io_count > 0 && dst[*io_count - 1].lcn + dst[*io_count - 1].clusters == extra[i].lcn)
        {
            dst[*io_count - 1].clusters += extra[i].clusters;
        }
        else if (*io_count < max_runs)
        {
            dst[*io_count] = extra[i];
            ++(*io_count);
        }
        else
        {
            return Err{ErrorCode::OutOfMemory};
        }
    }
    return {};
}

// Grow or promote a regular file `rec` to non-resident up to `target_size`
// clusters, leaving existing payload `[0..old_size)` intact and zeroing gaps.
Result<void> EnsureNonResidentCapacity(Volume& v, u64 mft_ref, u8* rec, const DataLocation& old_data, u64 target_size,
                                       DataRun* out_runs, u32* out_run_count, u64* out_alloc_bytes,
                                       DataRun* out_added_runs, u32* out_added_count)
{
    *out_added_count = 0;
    const u32 bpc = u32(v.bytes_per_sector) * u32(v.sectors_per_cluster);
    u64 target_clusters = 0;
    if (AddOverflowU64(target_size, bpc - 1, &target_clusters))
        return Err{ErrorCode::Overflow};
    target_clusters /= bpc;
    if (target_clusters == 0)
        target_clusters = 1;

    if (MulOverflowU64(target_clusters, bpc, out_alloc_bytes))
        return Err{ErrorCode::Overflow};

    if (old_data.resident)
    {
        u8 saved_resident[kMaxMftRecordSize];
        if (old_data.size_bytes > sizeof(saved_resident))
            return Err{ErrorCode::Corrupt};
        if (old_data.size_bytes > 0)
            ByteCopy(saved_resident, rec + old_data.resident_offset, old_data.size_bytes);

        DataRun runs[kMaxDataRuns];
        u32 run_count = 0;
        RESULT_TRY(AllocClusters(v, target_clusters, runs, kMaxDataRuns, &run_count));

        // Populate old resident bytes and zero-fill trailing space in first/new clusters.
        auto z = ZeroRunStreamBytes(v, runs, run_count, 0, *out_alloc_bytes);
        if (!z)
        {
            (void)FreeClusterRuns(v, runs, run_count);
            return z;
        }
        if (old_data.size_bytes > 0)
        {
            auto w = WriteRunStreamBytes(v, runs, run_count, 0, old_data.size_bytes, saved_resident);
            if (!w)
            {
                (void)FreeClusterRuns(v, runs, run_count);
                return w;
            }
        }
        for (u32 i = 0; i < run_count; ++i)
        {
            out_runs[i] = runs[i];
            out_added_runs[i] = runs[i];
        }
        *out_run_count = run_count;
        *out_added_count = run_count;
        return {};
    }

    u64 old_clusters = 0;
    for (u32 i = 0; i < old_data.run_count; ++i)
    {
        if (old_data.runs[i].lcn == kSparseLcn)
            return Err{ErrorCode::Unsupported};
        out_runs[i] = old_data.runs[i];
        old_clusters += old_data.runs[i].clusters;
    }
    *out_run_count = old_data.run_count;

    if (target_clusters <= old_clusters)
    {
        *out_alloc_bytes = old_clusters * bpc;
        return {};
    }

    const u64 extra_clusters = target_clusters - old_clusters;
    DataRun extra[kMaxDataRuns];
    u32 extra_count = 0;
    RESULT_TRY(AllocClusters(v, extra_clusters, extra, kMaxDataRuns, &extra_count));

    DataRun merged[kMaxDataRuns];
    u32 merged_count = *out_run_count;
    for (u32 i = 0; i < merged_count; ++i)
        merged[i] = out_runs[i];

    auto app = AppendCoalescedRuns(merged, &merged_count, kMaxDataRuns, extra, extra_count);
    if (!app)
    {
        (void)FreeClusterRuns(v, extra, extra_count);
        return app;
    }
    auto z = ZeroRunStreamBytes(v, extra, extra_count, 0, extra_clusters * bpc);
    if (!z)
    {
        (void)FreeClusterRuns(v, extra, extra_count);
        return z;
    }

    for (u32 i = 0; i < merged_count; ++i)
        out_runs[i] = merged[i];
    for (u32 i = 0; i < extra_count; ++i)
        out_added_runs[i] = extra[i];
    *out_run_count = merged_count;
    *out_added_count = extra_count;
    (void)mft_ref;
    return {};
}

// ---------------------------------------------------------------------------
// `$Boot` and system record helpers for NtfsFormatOwnedForTest.
// ---------------------------------------------------------------------------

void InitBlankMftRecord(u8* rec, u32 rec_size, u16 bps, u16 seq, u16 flags)
{
    ByteZero(rec, rec_size);
    StoreLe32(rec + 0x00, kFileRecordMagic);
    StoreLe16(rec + 0x04, 0x30);
    StoreLe16(rec + 0x06, u16(1u + rec_size / bps));
    StoreLe64(rec + 0x08, 1);
    StoreLe16(rec + 0x10, seq);
    StoreLe16(rec + 0x12, 1);
    const u16 first_attr = u16(AlignedFirstAttrOffset(rec_size, bps));
    StoreLe16(rec + 0x14, first_attr);
    StoreLe16(rec + 0x16, flags);
    StoreLe32(rec + first_attr, kAttrTypeEnd);
    StoreLe32(rec + 0x18, u32(first_attr) + 8u);
    StoreLe32(rec + 0x1C, rec_size);
}

void AppendBasicMetadataAttrs(u8* rec, u32 rec_size, u64 parent_mft, const char* name, u32 file_attrs)
{
    u8 attr_tmp[512];
    u8 std_info[48];
    ByteZero(std_info, sizeof(std_info));
    StoreLe32(std_info + 0x20, file_attrs);
    const u32 si_len = BuildResidentAttr(attr_tmp, sizeof(attr_tmp), kAttrTypeStdInfo, nullptr, std_info, 48, nullptr);
    (void)UpsertAttribute(rec, rec_size, kAttrTypeStdInfo, nullptr, attr_tmp, si_len);

    const u32 name_len = StrLenU32(name);
    const u8 units = u8((name_len <= 127) ? name_len : 127u);
    u8 fn_val[320];
    const u32 fn_val_len = 0x42u + u32(units) * 2u;
    BuildFileNameValue(fn_val, fn_val_len, parent_mft | (1ull << 48), 0, 0, file_attrs, name, units);
    const u32 fn_len =
        BuildResidentAttr(attr_tmp, sizeof(attr_tmp), kAttrTypeFileName, nullptr, fn_val, fn_val_len, nullptr);
    (void)UpsertAttribute(rec, rec_size, kAttrTypeFileName, nullptr, attr_tmp, fn_len);
}

} // namespace

// ---------------------------------------------------------------------------
// Public scoped NTFS write APIs.
// ---------------------------------------------------------------------------

Result<void> NtfsWriteMftRecord(Volume& v, u64 record_num, const u8* rec)
{
    NtfsGuard guard;
    return WriteMftRecordInternal(v, record_num, rec);
}

Result<void> NtfsCreateFile(Volume& v, const char* path, bool is_dir, u64* out_mft_ref, u16* out_sequence)
{
    NtfsGuard guard;
    RESULT_TRY(RequireWritableVolume(v));
    if (out_mft_ref != nullptr)
        *out_mft_ref = 0;
    if (out_sequence != nullptr)
        *out_sequence = 0;

    u64 parent_mft = 0;
    u32 parent_sequence = kAnySequence;
    char leaf_name[128];
    RESULT_TRY(SplitParentPath(v, path, &parent_mft, &parent_sequence, leaf_name, sizeof(leaf_name)));

    DirEntry existing{};
    auto find_res = NtfsFindInDir(v, parent_mft, leaf_name, &existing, parent_sequence);
    if (find_res)
        return Err{ErrorCode::AlreadyExists};
    if (find_res.error() != ErrorCode::NotFound)
        return find_res;

    RESULT_TRY(NtfsReadMftRecord(v, parent_mft, g_w_parent_rec));
    if (!IsLiveDirectory(v, g_w_parent_rec, parent_mft, parent_sequence))
        return Err{ErrorCode::NotFound};
    const u16 parent_seq = LoadLe16(g_w_parent_rec + 0x10);
    const u64 parent_ref_seq = parent_mft | (u64(parent_seq ? parent_seq : 1u) << 48);

    u64 child_mft = 0;
    RESULT_TRY(AllocMftRecord(v, &child_mft));

    // Read prior slot header (if any) to bump sequence number cleanly.
    u16 child_seq = 1;
    if (NtfsReadMftRecord(v, child_mft, g_w_child_rec))
        child_seq = NextSequence(LoadLe16(g_w_child_rec + 0x10));

    const u32 rec_size = v.mft_record_size;
    const u16 bps = v.bytes_per_sector;
    const u32 bpc = u32(bps) * u32(v.sectors_per_cluster);
    InitBlankMftRecord(g_w_child_rec, rec_size, bps, child_seq, is_dir ? 0x0003u : 0x0001u);
    AppendBasicMetadataAttrs(g_w_child_rec, rec_size, parent_mft, leaf_name, is_dir ? kFileAttrDirectory : 0x20u);

    // Override $FILE_NAME's parent seq with actual parent_seq.
    const u32 fn_off = FindAttribute(g_w_child_rec, rec_size, kAttrTypeFileName);
    if (fn_off != 0)
        StoreLe64(g_w_child_rec + fn_off + LoadLe16(g_w_child_rec + fn_off + 0x14), parent_ref_seq);

    u8 attr_tmp[512];
    if (is_dir)
    {
        const u32 idx_blk =
            (v.index_block_size >= bps && v.index_block_size <= kMaxIndexBlockSize) ? v.index_block_size : 1024u;
        u8 ir_val[0x30];
        ByteZero(ir_val, sizeof(ir_val));
        StoreLe32(ir_val + 0x00, kAttrTypeFileName);
        StoreLe32(ir_val + 0x04, 1);
        StoreLe32(ir_val + 0x08, idx_blk);
        ir_val[0x0C] = u8(EncodeSizeAsBpbByte(idx_blk, bpc));
        StoreLe32(ir_val + 0x10, 0x10);
        StoreLe32(ir_val + 0x14, 0x20);
        StoreLe32(ir_val + 0x18, 0x20);
        WriteEndSentinel(ir_val + 0x20, false, 0);
        const u32 ir_len =
            BuildResidentAttr(attr_tmp, sizeof(attr_tmp), kAttrTypeIndexRoot, "$I30", ir_val, 0x30, nullptr);
        if (ir_len == 0 || !UpsertAttribute(g_w_child_rec, rec_size, kAttrTypeIndexRoot, "$I30", attr_tmp, ir_len))
        {
            (void)FreeMftRecordSlot(v, child_mft);
            return Err{ErrorCode::Corrupt};
        }
    }
    else
    {
        const u32 data_len = BuildResidentAttr(attr_tmp, sizeof(attr_tmp), kAttrTypeData, nullptr, nullptr, 0, nullptr);
        if (data_len == 0 || !UpsertAttribute(g_w_child_rec, rec_size, kAttrTypeData, nullptr, attr_tmp, data_len))
        {
            (void)FreeMftRecordSlot(v, child_mft);
            return Err{ErrorCode::Corrupt};
        }
    }

    CommitJournalEntry(v, kJournalOpCreate, child_mft, parent_mft);
    auto wr_child = WriteMftRecordInternal(v, child_mft, g_w_child_rec);
    if (!wr_child)
    {
        (void)FreeMftRecordSlot(v, child_mft);
        return wr_child;
    }

    const u64 child_ref_seq = child_mft | (u64(child_seq) << 48);
    auto ins = IndexInsertEntry(v, parent_mft, child_ref_seq, is_dir, leaf_name, 0, nullptr);
    if (!ins)
    {
        StoreLe16(g_w_child_rec + 0x16, 0x0000);
        (void)WriteMftRecordInternal(v, child_mft, g_w_child_rec);
        (void)FreeMftRecordSlot(v, child_mft);
        return ins;
    }

    if (out_mft_ref != nullptr)
        *out_mft_ref = child_mft;
    if (out_sequence != nullptr)
        *out_sequence = child_seq;
    return {};
}

namespace
{

Result<void> NtfsWriteFileImpl(Volume& v, u64 mft_ref, u64 offset, const void* buf, u64 len, u64* out_written,
                               bool allow_hole, u64* out_size_before, u32 expected_sequence)
{
    NtfsGuard guard;
    RESULT_TRY(RequireWritableVolume(v));
    if (mft_ref < kFirstUserMftRecord)
        return Err{ErrorCode::PermissionDenied};
    if (len > 0 && buf == nullptr)
        return Err{ErrorCode::InvalidArgument};
    u64 end_off = 0;
    if (AddOverflowU64(offset, len, &end_off))
        return Err{ErrorCode::Overflow};
    if (out_written != nullptr)
        *out_written = 0;

    RESULT_TRY(NtfsReadMftRecord(v, mft_ref, g_w_child_rec));
    const u16 rec_flags = LoadLe16(g_w_child_rec + 0x16);
    if (!RecordIsLive(v, g_w_child_rec, mft_ref, expected_sequence))
        return Err{ErrorCode::NotFound};
    if ((rec_flags & 0x0002u) != 0)
        return Err{ErrorCode::InvalidArgument}; // cannot write data stream to a directory

    const u32 data_off = FindAttribute(g_w_child_rec, v.mft_record_size, kAttrTypeData);
    if (data_off == 0)
        return Err{ErrorCode::NotFound};
    if ((LoadLe16(g_w_child_rec + data_off + 0x0C) & kAttrFlagUnsupportedMask) != 0)
        return Err{ErrorCode::Unsupported};

    DataLocation old_data{};
    RESULT_TRY(NtfsResolveData(v, g_w_child_rec, &old_data));
    if (out_size_before != nullptr)
        *out_size_before = old_data.size_bytes;
    if (!allow_hole && offset > old_data.size_bytes)
        return Err{ErrorCode::InvalidArgument};
    if (len == 0)
        return {};

    const u64 new_size = (end_off > old_data.size_bytes) ? end_off : old_data.size_bytes;
    const u64 max_res = MaxResidentDataCapacity(g_w_child_rec, v.mft_record_size);

    if (old_data.resident && new_size <= max_res && new_size <= sizeof(g_w_file_stage))
    {
        ByteZero(g_w_file_stage, new_size);
        if (old_data.size_bytes > 0)
            ByteCopy(g_w_file_stage, g_w_child_rec + old_data.resident_offset, old_data.size_bytes);
        ByteCopy(g_w_file_stage + offset, buf, len);
        RESULT_TRY(UpdateResidentData(v, mft_ref, g_w_child_rec, g_w_file_stage, new_size));
        if (out_written != nullptr)
            *out_written = len;
        return {};
    }

    DataRun runs[kMaxDataRuns];
    u32 run_count = 0;
    u64 alloc_bytes = 0;
    DataRun added_runs[kMaxDataRuns];
    u32 added_count = 0;

    RESULT_TRY(EnsureNonResidentCapacity(v, mft_ref, g_w_child_rec, old_data, new_size, runs, &run_count, &alloc_bytes,
                                         added_runs, &added_count));

    // Zero-fill any uninitialized gap [old_init .. offset) so raising
    // initialized_size never exposes stale cluster data when
    // old_data.initialized_size < old_data.size_bytes (gm:s24:04).
    const u64 old_init =
        (old_data.initialized_size < old_data.size_bytes) ? old_data.initialized_size : old_data.size_bytes;
    if (offset > old_init)
    {
        auto zg = ZeroRunStreamBytes(v, runs, run_count, old_init, offset - old_init);
        if (!zg)
        {
            (void)FreeClusterRuns(v, added_runs, added_count);
            return zg;
        }
    }

    auto wr_pay = WriteRunStreamBytes(v, runs, run_count, offset, len, static_cast<const u8*>(buf));
    if (!wr_pay)
    {
        (void)FreeClusterRuns(v, added_runs, added_count);
        return wr_pay;
    }

    const u64 new_init = (end_off > old_init) ? end_off : old_init;
    u8 attr_tmp[512];
    auto attr_res = BuildNonResidentAttr(attr_tmp, sizeof(attr_tmp), kAttrTypeData, nullptr, runs, run_count,
                                         alloc_bytes, new_size, new_init);
    if (!attr_res ||
        !UpsertAttribute(g_w_child_rec, v.mft_record_size, kAttrTypeData, nullptr, attr_tmp, attr_res.value()))
    {
        (void)FreeClusterRuns(v, added_runs, added_count);
        return Err{ErrorCode::BufferTooSmall};
    }

    CommitJournalEntry(v, kJournalOpWrite, mft_ref, len);
    auto wr_mft = WriteMftRecordInternal(v, mft_ref, g_w_child_rec);
    if (!wr_mft)
    {
        (void)FreeClusterRuns(v, added_runs, added_count);
        return wr_mft;
    }

    if (out_written != nullptr)
        *out_written = len;
    return {};
}

} // namespace

Result<void> NtfsWriteFile(Volume& v, u64 mft_ref, u64 offset, const void* buf, u64 len, u64* out_written,
                           u64* out_size_before, u32 expected_sequence)
{
    return NtfsWriteFileImpl(v, mft_ref, offset, buf, len, out_written, true, out_size_before, expected_sequence);
}

Result<void> NtfsWriteFileNoHole(Volume& v, u64 mft_ref, u64 offset, const void* buf, u64 len, u64* out_written,
                                 u32 expected_sequence)
{
    return NtfsWriteFileImpl(v, mft_ref, offset, buf, len, out_written, false, nullptr, expected_sequence);
}

Result<void> NtfsTruncateFile(Volume& v, u64 mft_ref, u64 new_size, u32 expected_sequence)
{
    NtfsGuard guard;
    RESULT_TRY(RequireWritableVolume(v));
    if (mft_ref < kFirstUserMftRecord)
        return Err{ErrorCode::PermissionDenied};

    RESULT_TRY(NtfsReadMftRecord(v, mft_ref, g_w_child_rec));
    const u16 rec_flags = LoadLe16(g_w_child_rec + 0x16);
    if (!RecordIsLive(v, g_w_child_rec, mft_ref, expected_sequence))
        return Err{ErrorCode::NotFound};
    if ((rec_flags & 0x0002u) != 0)
        return Err{ErrorCode::InvalidArgument};

    const u32 data_off = FindAttribute(g_w_child_rec, v.mft_record_size, kAttrTypeData);
    if (data_off == 0)
        return Err{ErrorCode::NotFound};
    if ((LoadLe16(g_w_child_rec + data_off + 0x0C) & kAttrFlagUnsupportedMask) != 0)
        return Err{ErrorCode::Unsupported};

    DataLocation old_data{};
    RESULT_TRY(NtfsResolveData(v, g_w_child_rec, &old_data));
    if (new_size == old_data.size_bytes)
        return {};
    if (!old_data.resident)
    {
        DataLocation bm_loc{};
        u64 total_clusters = 0;
        u64 clusters = 0;
        RESULT_TRY(LoadClusterBitmapData(v, &bm_loc, &total_clusters));
        RESULT_TRY(CountRunClusters(old_data.runs, old_data.run_count, total_clusters, &clusters));
    }

    const u32 bpc = u32(v.bytes_per_sector) * u32(v.sectors_per_cluster);
    const u64 max_res = MaxResidentDataCapacity(g_w_child_rec, v.mft_record_size);
    const u64 old_init =
        (old_data.initialized_size < old_data.size_bytes) ? old_data.initialized_size : old_data.size_bytes;

    // Grow path: zero-fill [old_init .. new_size) so previously uninitialized
    // tail bytes never become readable when initialized_size advances (gm:s24:04).
    if (new_size > old_data.size_bytes)
    {
        if (old_data.resident && new_size <= max_res && new_size <= sizeof(g_w_file_stage))
        {
            ByteZero(g_w_file_stage, new_size);
            if (old_data.size_bytes > 0)
                ByteCopy(g_w_file_stage, g_w_child_rec + old_data.resident_offset, old_data.size_bytes);
            return UpdateResidentData(v, mft_ref, g_w_child_rec, g_w_file_stage, new_size);
        }

        DataRun runs[kMaxDataRuns];
        u32 run_count = 0;
        u64 alloc_bytes = 0;
        DataRun added_runs[kMaxDataRuns];
        u32 added_count = 0;
        RESULT_TRY(EnsureNonResidentCapacity(v, mft_ref, g_w_child_rec, old_data, new_size, runs, &run_count,
                                             &alloc_bytes, added_runs, &added_count));
        auto zg = ZeroRunStreamBytes(v, runs, run_count, old_init, new_size - old_init);
        if (!zg)
        {
            (void)FreeClusterRuns(v, added_runs, added_count);
            return zg;
        }
        u8 attr_tmp[512];
        auto attr_res = BuildNonResidentAttr(attr_tmp, sizeof(attr_tmp), kAttrTypeData, nullptr, runs, run_count,
                                             alloc_bytes, new_size, new_size);
        if (!attr_res)
        {
            (void)FreeClusterRuns(v, added_runs, added_count);
            return Err{attr_res.error()};
        }
        auto up = UpsertAttribute(g_w_child_rec, v.mft_record_size, kAttrTypeData, nullptr, attr_tmp, attr_res.value());
        if (!up)
        {
            (void)FreeClusterRuns(v, added_runs, added_count);
            return up;
        }
        CommitJournalEntry(v, kJournalOpTruncate, mft_ref, new_size);
        auto wr = WriteMftRecordInternal(v, mft_ref, g_w_child_rec);
        if (!wr)
        {
            (void)FreeClusterRuns(v, added_runs, added_count);
            return wr;
        }
        return {};
    }

    // Shrink path (new_size < old_data.size_bytes).
    if (old_data.resident)
    {
        ByteZero(g_w_file_stage, new_size);
        if (new_size > 0)
            ByteCopy(g_w_file_stage, g_w_child_rec + old_data.resident_offset, new_size);
        return UpdateResidentData(v, mft_ref, g_w_child_rec, g_w_file_stage, new_size);
    }

    // Demote back to resident `$DATA` when shrinking small enough (`new_size == 0`
    // or <= max_res), committing MFT record before freeing clusters. Zero-fill
    // any bytes past `old_init` instead of reading stale cluster bytes (gm:s24:04).
    if (new_size <= max_res && new_size <= sizeof(g_w_file_stage))
    {
        if (new_size > 0)
        {
            ByteZero(g_w_file_stage, new_size);
            const u64 valid_copy = (new_size < old_init) ? new_size : old_init;
            if (valid_copy > 0)
                RESULT_TRY(
                    ReadRunStreamBytes(v, old_data.runs, old_data.run_count, 0, valid_copy, g_w_file_stage, true));
        }
        u8 attr_tmp[kMaxMftRecordSize];
        const u32 res_len = BuildResidentAttr(attr_tmp, sizeof(attr_tmp), kAttrTypeData, nullptr,
                                              (new_size > 0) ? g_w_file_stage : nullptr, u32(new_size), nullptr);
        if (res_len != 0 &&
            UpsertAttribute(g_w_child_rec, v.mft_record_size, kAttrTypeData, nullptr, attr_tmp, res_len))
        {
            CommitJournalEntry(v, kJournalOpTruncate, mft_ref, new_size);
            RESULT_TRY(WriteMftRecordInternal(v, mft_ref, g_w_child_rec));
            return FreeClusterRuns(v, old_data.runs, old_data.run_count);
        }
    }

    // Shrink while staying non-resident; release tail clusters past `keep_clusters`.
    const u64 keep_clusters = (new_size + bpc - 1) / bpc;
    DataRun kept[kMaxDataRuns];
    u32 kept_count = 0;
    DataRun freed[kMaxDataRuns];
    u32 freed_count = 0;
    u64 rem = keep_clusters;

    for (u32 i = 0; i < old_data.run_count; ++i)
    {
        const DataRun r = old_data.runs[i];
        if (r.lcn == kSparseLcn)
            return Err{ErrorCode::Unsupported};
        if (rem >= r.clusters)
        {
            kept[kept_count++] = r;
            rem -= r.clusters;
        }
        else if (rem > 0)
        {
            kept[kept_count++] = DataRun{r.lcn, rem};
            freed[freed_count++] = DataRun{r.lcn + rem, r.clusters - rem};
            rem = 0;
        }
        else
        {
            freed[freed_count++] = r;
        }
    }

    const u64 new_alloc = keep_clusters * bpc;
    if (new_alloc > new_size)
        (void)ZeroRunStreamBytes(v, kept, kept_count, new_size, new_alloc - new_size);

    // Preserve the uninitialized tail: never bump initialized_size up to
    // new_size. 0 stays 0 (the whole file still reads as zeros).
    const u64 new_init = (old_init < new_size) ? old_init : new_size;

    u8 attr_tmp[512];
    auto attr_res = BuildNonResidentAttr(attr_tmp, sizeof(attr_tmp), kAttrTypeData, nullptr, kept, kept_count,
                                         new_alloc, new_size, new_init);
    if (!attr_res)
        return Err{attr_res.error()};
    RESULT_TRY(UpsertAttribute(g_w_child_rec, v.mft_record_size, kAttrTypeData, nullptr, attr_tmp, attr_res.value()));
    CommitJournalEntry(v, kJournalOpTruncate, mft_ref, new_size);
    RESULT_TRY(WriteMftRecordInternal(v, mft_ref, g_w_child_rec));
    return FreeClusterRuns(v, freed, freed_count);
}

Result<void> NtfsDeleteFile(Volume& v, const char* path, u64 only_record, u16 only_sequence)
{
    NtfsGuard guard;
    RESULT_TRY(RequireWritableVolume(v));

    u64 parent_mft = 0;
    u32 parent_sequence = kAnySequence;
    char leaf_name[128];
    RESULT_TRY(SplitParentPath(v, path, &parent_mft, &parent_sequence, leaf_name, sizeof(leaf_name)));

    DirEntry target{};
    RESULT_TRY(NtfsFindInDir(v, parent_mft, leaf_name, &target, parent_sequence));
    if (target.mft_reference < kFirstUserMftRecord)
        return Err{ErrorCode::PermissionDenied};
    if (only_record != 0 && (target.mft_reference != only_record || target.sequence != only_sequence))
        return Err{ErrorCode::NotFound};

    RESULT_TRY(NtfsReadMftRecord(v, target.mft_reference, g_w_child_rec));
    RESULT_TRY(RequireEntryTarget(v, target, g_w_child_rec));
    if (target.is_directory)
    {
        DirEntry probe_ent{};
        u32 ent_count = 0;
        RESULT_TRY(NtfsEnumerateDir(v, target.mft_reference, &probe_ent, 1, &ent_count, target.sequence));
        if (ent_count > 0)
            return Err{ErrorCode::BadState};
    }
    RESULT_TRY(RequireFreeable(v, target.mft_reference, g_w_child_rec));

    CommitJournalEntry(v, kJournalOpDelete, target.mft_reference, parent_mft);
    RESULT_TRY(IndexRemoveEntry(v, parent_mft, leaf_name, EntryReference(target)));
    return FreeRecordResources(v, target.mft_reference, g_w_child_rec);
}

Result<void> NtfsRename(Volume& v, const char* old_path, const char* new_path)
{
    NtfsGuard guard;
    RESULT_TRY(RequireWritableVolume(v));

    u64 src_parent = 0;
    u32 src_parent_sequence = kAnySequence;
    char src_leaf[128];
    RESULT_TRY(SplitParentPath(v, old_path, &src_parent, &src_parent_sequence, src_leaf, sizeof(src_leaf)));

    u64 dst_parent = 0;
    u32 dst_parent_sequence = kAnySequence;
    char dst_leaf[128];
    RESULT_TRY(SplitParentPath(v, new_path, &dst_parent, &dst_parent_sequence, dst_leaf, sizeof(dst_leaf)));

    DirEntry src_entry{};
    RESULT_TRY(NtfsFindInDir(v, src_parent, src_leaf, &src_entry, src_parent_sequence));
    if (src_entry.mft_reference < kFirstUserMftRecord)
        return Err{ErrorCode::PermissionDenied};
    RESULT_TRY(NtfsReadMftRecord(v, src_entry.mft_reference, g_w_child_rec));
    RESULT_TRY(RequireEntryTarget(v, src_entry, g_w_child_rec));

    if (src_entry.is_directory)
    {
        auto desc = IsDescendantOrSelfDir(v, dst_parent, src_entry.mft_reference);
        if (!desc)
            return Err{desc.error()};
        if (desc.value())
            return Err{ErrorCode::InvalidArgument};
    }

    bool ci_equal_in_same_dir = false;
    if (src_parent == dst_parent)
    {
        u16 src_u16[128];
        const u32 slen = StrLenU32(src_leaf);
        for (u32 i = 0; i < slen; ++i)
            src_u16[i] = u16(u8(src_leaf[i]));
        ci_equal_in_same_dir = duetos_ntfs_compare_names_ascii_ci(src_u16, slen, reinterpret_cast<const u8*>(dst_leaf),
                                                                  StrLenU32(dst_leaf)) == 0;
        if (ci_equal_in_same_dir && StrEqLocal(src_leaf, dst_leaf))
            return {}; // exact self-rename no-op
    }

    DirEntry dst_existing{};
    bool dst_exists = false;
    if (!ci_equal_in_same_dir)
    {
        auto dfind = NtfsFindInDir(v, dst_parent, dst_leaf, &dst_existing, dst_parent_sequence);
        if (dfind)
        {
            // Two names of one file: replacing it by itself would free it. A
            // stale entry can have the same record number; it is no such name
            // and goes on to the check that refuses it.
            if (EntryReference(dst_existing) == EntryReference(src_entry))
                return {};
            dst_exists = true;
            if (src_entry.is_directory || dst_existing.is_directory || dst_existing.mft_reference < kFirstUserMftRecord)
                return Err{ErrorCode::AlreadyExists};
        }
        else if (dfind.error() != ErrorCode::NotFound)
        {
            return dfind;
        }
    }

    // Everything that can refuse comes before the first directory change: the
    // state of all records involved, then the updated child `$FILE_NAME` (which
    // may not fit into a tiny record).
    RESULT_TRY(RequireSingleName(g_w_child_rec));
    RESULT_TRY(NtfsReadMftRecord(v, dst_parent, g_w_aux_rec));
    if (!IsLiveDirectory(v, g_w_aux_rec, dst_parent, dst_parent_sequence))
        return Err{ErrorCode::NotFound};
    const u16 dst_parent_seq = LoadLe16(g_w_aux_rec + 0x10);
    const u64 dst_parent_ref_seq = dst_parent | (u64(dst_parent_seq ? dst_parent_seq : 1u) << 48);
    const u64 child_ref_seq = EntryReference(src_entry);

    const u8 dst_units = u8(StrLenU32(dst_leaf));
    const u32 fn_val_len = 0x42u + u32(dst_units) * 2u;
    u8 fn_val[320];
    BuildFileNameValue(fn_val, fn_val_len, dst_parent_ref_seq, 0, 0,
                       src_entry.is_directory ? kFileAttrDirectory : 0x20u, dst_leaf, dst_units);
    u8 attr_tmp[512];
    const u32 fn_attr_len =
        BuildResidentAttr(attr_tmp, sizeof(attr_tmp), kAttrTypeFileName, nullptr, fn_val, fn_val_len, nullptr);
    if (fn_attr_len == 0)
        return Err{ErrorCode::InvalidArgument};
    RESULT_TRY(UpsertAttribute(g_w_child_rec, v.mft_record_size, kAttrTypeFileName, nullptr, attr_tmp, fn_attr_len));

    // The overwritten target, if any, stays in g_w_aux_rec until it is freed.
    if (dst_exists)
    {
        RESULT_TRY(NtfsReadMftRecord(v, dst_existing.mft_reference, g_w_aux_rec));
        RESULT_TRY(RequireEntryTarget(v, dst_existing, g_w_aux_rec));
        RESULT_TRY(RequireFreeable(v, dst_existing.mft_reference, g_w_aux_rec));
    }

    const u64 replace_ref = dst_exists ? EntryReference(dst_existing) : (ci_equal_in_same_dir ? child_ref_seq : 0);
    bool replaced = false;
    RESULT_TRY(
        IndexInsertEntry(v, dst_parent, child_ref_seq, src_entry.is_directory, dst_leaf, replace_ref, &replaced));

    if (ci_equal_in_same_dir && !replaced)
    {
        // The entry that was looked up is not the one the new name sorts to
        // (a name outside ASCII): take the second name back.
        (void)IndexRemoveEntry(v, dst_parent, dst_leaf, child_ref_seq);
        return Err{ErrorCode::Corrupt};
    }
    if (!ci_equal_in_same_dir)
    {
        auto rem = IndexRemoveEntry(v, src_parent, src_leaf, child_ref_seq);
        if (!rem)
        {
            // Rollback dst_parent mutation: remove the new entry if dst did not
            // exist, or restore the overwritten destination entry if it did (db:s24:01).
            if (!replaced)
            {
                (void)IndexRemoveEntry(v, dst_parent, dst_leaf, child_ref_seq);
            }
            else
            {
                const char* restore_name = (dst_existing.name[0] != '\0') ? dst_existing.name : dst_leaf;
                (void)IndexInsertEntry(v, dst_parent, EntryReference(dst_existing), dst_existing.is_directory,
                                       restore_name, child_ref_seq, nullptr);
            }
            return rem;
        }
    }

    CommitJournalEntry(v, kJournalOpRename, src_entry.mft_reference, dst_parent);
    RESULT_TRY(WriteMftRecordInternal(v, src_entry.mft_reference, g_w_child_rec));

    if (dst_exists && replaced)
        RESULT_TRY(FreeRecordResources(v, dst_existing.mft_reference, g_w_aux_rec));
    return {};
}

// ---------------------------------------------------------------------------
// Synthetic DuetOS-owned volume formatter for self-tests and host CTests.
// ---------------------------------------------------------------------------

Result<void> NtfsFormatOwnedForTest(u32 block_handle, u64 total_sectors, u16 bytes_per_sector, u8 sectors_per_cluster,
                                    u32 mft_record_size, u32 index_block_size)
{
    NtfsGuard guard;
    if (block_handle >= drivers::storage::BlockDeviceCount())
        return Err{ErrorCode::InvalidArgument};
    const u32 generation = drivers::storage::BlockDeviceGeneration(block_handle);
    if (!drivers::storage::BlockDeviceIsWritable(block_handle))
        return Err{ErrorCode::PermissionDenied};
    const u32 dev_bps = drivers::storage::BlockDeviceSectorSize(block_handle);
    if (dev_bps != bytes_per_sector || !ValidateNtfsSectorGeometry(bytes_per_sector, dev_bps, sectors_per_cluster,
                                                                   static_cast<u32>(sizeof(g_w_io_stage))))
        return Err{ErrorCode::InvalidArgument};
    if (!IsPowerOfTwoU32(mft_record_size) || mft_record_size < bytes_per_sector || mft_record_size > kMaxMftRecordSize)
        return Err{ErrorCode::InvalidArgument};
    if (!IsPowerOfTwoU32(index_block_size) || index_block_size < bytes_per_sector ||
        index_block_size > kMaxIndexBlockSize)
        return Err{ErrorCode::InvalidArgument};
    if (drivers::storage::BlockDeviceSectorCount(block_handle) < total_sectors)
        return Err{ErrorCode::InvalidArgument};

    const u32 bpc = u32(bytes_per_sector) * u32(sectors_per_cluster);
    const u64 total_clusters = total_sectors / sectors_per_cluster;
    const u64 mft_lcn = 2;
    const u32 init_mft_records = (total_clusters >= 192) ? 48u : 32u;
    const u64 mft_clusters = (u64(init_mft_records) * mft_record_size + bpc - 1) / bpc;
    const u64 mft_mirr_lcn = mft_lcn + mft_clusters;
    const u64 mirr_clusters = (u64(4) * mft_record_size + bpc - 1) / bpc;
    const u64 log_lcn = mft_mirr_lcn + mirr_clusters;
    const u64 log_clusters = (2048u + bpc - 1) / bpc;
    const u64 bm_lcn = log_lcn + log_clusters;
    const u64 bm_bytes = (total_clusters + 7) / 8;
    const u64 bm_clusters = (bm_bytes + bpc - 1) / bpc;
    const u64 meta_end = bm_lcn + bm_clusters;
    if (meta_end + 8 > total_clusters)
        return Err{ErrorCode::InvalidArgument};

    drivers::storage::BlockOwnedRegionAdd(block_handle, 0, total_sectors, "ntfs-owned");

    // Zero metadata clusters cleanly via `.bss` staging buffer.
    ByteZero(g_w_io_stage, bytes_per_sector);
    for (u64 lba = 0; lba < meta_end * sectors_per_cluster; ++lba)
    {
        if (drivers::storage::BlockDeviceWrite(block_handle, lba, 1, g_w_io_stage) < 0)
            return Err{ErrorCode::IoError};
    }

    // Write NTFS Boot Sector at LBA 0.
    ByteZero(g_w_io_stage, bytes_per_sector);
    g_w_io_stage[0] = 0xEB;
    g_w_io_stage[1] = 0x52;
    g_w_io_stage[2] = 0x90;
    static constexpr char kOem[] = "NTFS    ";
    ByteCopy(g_w_io_stage + 3, kOem, 8);
    StoreLe16(g_w_io_stage + 0x0B, bytes_per_sector);
    g_w_io_stage[0x0D] = sectors_per_cluster;
    g_w_io_stage[0x15] = 0xF8;
    StoreLe64(g_w_io_stage + 0x28, total_sectors);
    StoreLe64(g_w_io_stage + 0x30, mft_lcn);
    StoreLe64(g_w_io_stage + 0x38, mft_mirr_lcn);
    g_w_io_stage[0x40] = u8(EncodeSizeAsBpbByte(mft_record_size, bpc));
    g_w_io_stage[0x44] = u8(EncodeSizeAsBpbByte(index_block_size, bpc));
    StoreLe64(g_w_io_stage + 0x48, kDuetOsVolumeSerial);
    g_w_io_stage[510] = 0x55;
    g_w_io_stage[511] = 0xAA;
    if (drivers::storage::BlockDeviceWrite(block_handle, 0, 1, g_w_io_stage) < 0)
        return Err{ErrorCode::IoError};

    // Write backup boot sector at last sector of partition.
    if (total_sectors > 1)
    {
        if (drivers::storage::BlockDeviceWrite(block_handle, total_sectors - 1, 1, g_w_io_stage) < 0)
            return Err{ErrorCode::IoError};
    }

    // Build synthetic Volume handle temporarily for staging `$MFT` / `$LogFile` / `$Bitmap`.
    Volume tmp_vol{};
    tmp_vol.block_handle = block_handle;
    tmp_vol.block_generation = generation;
    tmp_vol.bytes_per_sector = bytes_per_sector;
    tmp_vol.sectors_per_cluster = sectors_per_cluster;
    tmp_vol.mft_record_size = mft_record_size;
    tmp_vol.index_block_size = index_block_size;
    tmp_vol.total_sectors = total_sectors;
    tmp_vol.mft_lcn = mft_lcn;
    tmp_vol.volume_serial = kDuetOsVolumeSerial;
    tmp_vol.read_only = false;
    tmp_vol.journal_lsn = 1;

    // Initialize cluster `$Bitmap` stream on disk marking [0 .. meta_end) in use.
    DataRun bm_run{bm_lcn, bm_clusters};
    u64 bm_cur_byte = 0;
    const u64 bm_alloc_bytes = bm_clusters * bpc;
    while (bm_cur_byte < bm_alloc_bytes)
    {
        u64 chunk = bm_alloc_bytes - bm_cur_byte;
        if (chunk > kBitmapWindowBytes)
            chunk = kBitmapWindowBytes;
        ByteZero(g_w_bm_window, chunk);
        const u64 win_start_bit = bm_cur_byte * 8ull;
        const u64 win_end_bit = win_start_bit + chunk * 8ull;
        for (u64 bit = win_start_bit; bit < win_end_bit; ++bit)
        {
            if (bit == 0 || (bit >= mft_lcn && bit < meta_end) || bit >= total_clusters)
                (void)duetos_ntfs_bitmap_set(g_w_bm_window, u32(chunk), bit - win_start_bit);
        }
        RESULT_TRY(WriteRunStreamBytes(tmp_vol, &bm_run, 1, bm_cur_byte, chunk, g_w_bm_window));
        bm_cur_byte += chunk;
    }

    // Initialize `$LogFile` (record 2) restart header.
    DataRun log_run{log_lcn, log_clusters};
    ByteZero(g_w_journal_buf, sizeof(g_w_journal_buf));
    StoreLe32(g_w_journal_buf + 0x00, kJournalMagicRcrd);
    StoreLe32(g_w_journal_buf + 0x04, kJournalHeaderBytes);
    StoreLe64(g_w_journal_buf + 0x08, 1);
    RESULT_TRY(WriteRunStreamBytes(tmp_vol, &log_run, 1, 0, kJournalHeaderBytes, g_w_journal_buf));

    // Write system MFT records 0..11 and blank records 12..init_mft_records - 1.
    static constexpr const char* kSysNames[12] = {"$MFT",    "$MFTMirr", "$LogFile", "$Volume", "$AttrDef", ".",
                                                  "$Bitmap", "$Boot",    "$BadClus", "$Secure", "$UpCase",  "$Extend"};
    u8 attr_tmp[512];
    for (u32 idx = 0; idx < init_mft_records; ++idx)
    {
        const bool sys = (idx < 12);
        const bool is_dir = (idx == kMftRecordRoot || idx == kMftRecordExtend);
        InitBlankMftRecord(g_w_child_rec, mft_record_size, bytes_per_sector, 1,
                           sys ? (is_dir ? 0x0003u : 0x0001u) : 0x0000u);
        if (sys)
        {
            AppendBasicMetadataAttrs(g_w_child_rec, mft_record_size, kMftRecordRoot, kSysNames[idx],
                                     is_dir ? kFileAttrDirectory : 0x06u);
        }

        if (idx == kMftRecordMft)
        {
            DataRun mft_run{mft_lcn, mft_clusters};
            const u64 mft_sz = mft_clusters * bpc;
            auto da =
                BuildNonResidentAttr(attr_tmp, sizeof(attr_tmp), kAttrTypeData, nullptr, &mft_run, 1, mft_sz,
                                     u64(init_mft_records) * mft_record_size, u64(init_mft_records) * mft_record_size);
            RESULT_TRY(da);
            RESULT_TRY(UpsertAttribute(g_w_child_rec, mft_record_size, kAttrTypeData, nullptr, attr_tmp, da.value()));

            u8 mft_bm[32] = {};
            for (u32 b = 0; b < kFirstUserMftRecord; ++b)
                (void)duetos_ntfs_bitmap_set(mft_bm, sizeof(mft_bm), b);
            const u32 bm_need = (init_mft_records + 7) / 8;
            const u32 bma =
                BuildResidentAttr(attr_tmp, sizeof(attr_tmp), kAttrTypeBitmap, nullptr, mft_bm, bm_need, nullptr);
            RESULT_TRY(UpsertAttribute(g_w_child_rec, mft_record_size, kAttrTypeBitmap, nullptr, attr_tmp, bma));
        }
        else if (idx == kMftRecordMftMirr)
        {
            DataRun mr{mft_mirr_lcn, mirr_clusters};
            const u64 sz = mirr_clusters * bpc;
            auto da = BuildNonResidentAttr(attr_tmp, sizeof(attr_tmp), kAttrTypeData, nullptr, &mr, 1, sz, sz, sz);
            RESULT_TRY(da);
            RESULT_TRY(UpsertAttribute(g_w_child_rec, mft_record_size, kAttrTypeData, nullptr, attr_tmp, da.value()));
        }
        else if (idx == kMftRecordLogFile)
        {
            const u64 sz = log_clusters * bpc;
            auto da = BuildNonResidentAttr(attr_tmp, sizeof(attr_tmp), kAttrTypeData, nullptr, &log_run, 1, sz, sz, sz);
            RESULT_TRY(da);
            RESULT_TRY(UpsertAttribute(g_w_child_rec, mft_record_size, kAttrTypeData, nullptr, attr_tmp, da.value()));
        }
        else if (idx == kMftRecordRoot)
        {
            u8 ir_val[0x30];
            ByteZero(ir_val, sizeof(ir_val));
            StoreLe32(ir_val + 0x00, kAttrTypeFileName);
            StoreLe32(ir_val + 0x04, 1);
            StoreLe32(ir_val + 0x08, index_block_size);
            ir_val[0x0C] = u8(EncodeSizeAsBpbByte(index_block_size, bpc));
            StoreLe32(ir_val + 0x10, 0x10);
            StoreLe32(ir_val + 0x14, 0x20);
            StoreLe32(ir_val + 0x18, 0x20);
            WriteEndSentinel(ir_val + 0x20, false, 0);
            const u32 ir_len =
                BuildResidentAttr(attr_tmp, sizeof(attr_tmp), kAttrTypeIndexRoot, "$I30", ir_val, 0x30, nullptr);
            RESULT_TRY(UpsertAttribute(g_w_child_rec, mft_record_size, kAttrTypeIndexRoot, "$I30", attr_tmp, ir_len));
        }
        else if (idx == kMftRecordBitmap)
        {
            const u64 sz = bm_clusters * bpc;
            auto da = BuildNonResidentAttr(attr_tmp, sizeof(attr_tmp), kAttrTypeData, nullptr, &bm_run, 1, sz, bm_bytes,
                                           bm_bytes);
            RESULT_TRY(da);
            RESULT_TRY(UpsertAttribute(g_w_child_rec, mft_record_size, kAttrTypeData, nullptr, attr_tmp, da.value()));
        }
        else if (idx == kMftRecordBoot)
        {
            DataRun br{0, 1};
            auto da = BuildNonResidentAttr(attr_tmp, sizeof(attr_tmp), kAttrTypeData, nullptr, &br, 1, bpc,
                                           bytes_per_sector, bytes_per_sector);
            RESULT_TRY(da);
            RESULT_TRY(UpsertAttribute(g_w_child_rec, mft_record_size, kAttrTypeData, nullptr, attr_tmp, da.value()));
        }

        RESULT_TRY(WriteMftRecordInternal(tmp_vol, idx, g_w_child_rec));
        if (idx < 4)
        {
            // Mirror records 0..3 into `$MFTMirr`.
            const u64 mirr_lba = mft_mirr_lcn * sectors_per_cluster + u64(idx) * (mft_record_size / bytes_per_sector);
            if (drivers::storage::BlockDeviceWrite(block_handle, mirr_lba, mft_record_size / bytes_per_sector,
                                                   g_w_stage_rec) < 0)
                return Err{ErrorCode::IoError};
        }
    }

    if (drivers::storage::BlockDeviceFlush(block_handle) < 0)
        return Err{ErrorCode::IoError};
    return {};
}

Result<u32> NtfsCreateOwnedVolumeInRam(const char* name, u64 total_sectors, u16 bytes_per_sector,
                                       u8 sectors_per_cluster, u32 mft_record_size, u32 index_block_size)
{
    if (name == nullptr)
        return Err{ErrorCode::InvalidArgument};
    const u32 h = drivers::storage::RamBlockDeviceCreate(name, bytes_per_sector, total_sectors);
    if (h == drivers::storage::kBlockHandleInvalid)
        return Err{ErrorCode::OutOfMemory};
    RESULT_TRY(NtfsFormatOwnedForTest(h, total_sectors, bytes_per_sector, sectors_per_cluster, mft_record_size,
                                      index_block_size));
    RESULT_TRY(NtfsProbe(h));
    return h;
}

} // namespace duetos::fs::ntfs
