// DuetOS NTFS metadata C FFI — hand-written. Mirrors
// kernel/fs/ntfs_rust/src/lib.rs.
//
// The C++ wrapper in kernel/fs/ntfs.cpp delegates boot-sector parse,
// MFT record header decode, resident $FILE_NAME walk, and runlist
// (mapping-pairs) decode to this crate. UTF-16 → ASCII glyph
// filtering still lives in C++ (`util::Utf16CpToSafeAscii`) because
// the crate has no business pulling the project's glyph table in.

#pragma once

#include "util/types.h"

namespace duetos::fs::ntfs
{

struct DuetosNtfsBootSector
{
    u16 bytes_per_sector;
    u8 sectors_per_cluster;
    u8 _pad0;
    u64 total_sectors;
    u64 mft_lcn;
    u64 mft_mirror_lcn;
    i8 clusters_per_mft_record;
    i8 clusters_per_index_block;
    u8 _pad1[2];
    u64 volume_serial;
    u8 ok;
    u8 _pad2[7];
};

struct DuetosNtfsMftRecordHeader
{
    u16 first_attribute_offset;
    u16 flags;
    u8 in_use;
    u8 is_directory;
    u8 _pad[4];
    u8 ok;
    u8 _pad2[7];
};

struct DuetosNtfsFileNameSpan
{
    u32 utf16_offset;
    u8 utf16_units;
    u8 _pad[3];
    u8 ok;
    u8 _pad2[7];
};

struct DuetosNtfsRunlistEntry
{
    u64 length_clusters;
    u64 lcn;
    u8 is_sparse;
    u8 _pad[7];
    u32 bytes_consumed;
    u8 ok;
    u8 _pad2[3];
};

extern "C"
{
    /// Probe + parse an NTFS boot sector. Returns true with
    /// `out->ok = 1` only if the OEM ID ("NTFS    "), MBR signature
    /// (0x55 0xAA at offset 510), `bytes_per_sector` ∈ {256, 512,
    /// 1024, 2048, 4096}, and `sectors_per_cluster` ∈ {1, 2, 4, 8,
    /// 16, 32, 64, 128} all pass.
    bool duetos_ntfs_parse_boot_sector(const u8* buf, usize len, DuetosNtfsBootSector* out);

    /// Decode the BPB `clusters_per_mft_record` byte into a byte
    /// size. Positive: that many clusters per record. Negative N:
    /// record size = 2^(-N). Returns 0 on out-of-range shifts so
    /// the caller can reject.
    u32 duetos_ntfs_decode_mft_record_size(i8 raw, u32 bytes_per_cluster);

    /// Parse an MFT record header (the FILE signature + flags +
    /// first-attribute offset).
    bool duetos_ntfs_parse_mft_record_header(const u8* rec, usize rec_len, usize rec_size,
                                             DuetosNtfsMftRecordHeader* out);

    /// Walk an MFT record's attribute list and return the byte
    /// span of the first resident $FILE_NAME attribute's UTF-16
    /// name. Caller does the UTF-16 → ASCII translation.
    bool duetos_ntfs_find_resident_file_name(const u8* rec, usize rec_len, usize rec_size, DuetosNtfsFileNameSpan* out);

    /// Decode one mapping-pair runlist entry. `prev_lcn` is the
    /// running absolute LCN (pass 0 for the first call).
    /// `out->ok == 1` for a regular run, `out->ok == 0` with
    /// `out->bytes_consumed == 1` on the end-of-runlist terminator
    /// byte, `false` on a hard parse error.
    bool duetos_ntfs_parse_runlist_entry(const u8* buf, usize len, u64 prev_lcn, DuetosNtfsRunlistEntry* out);

    /// Encode `run_count` contiguous LCN extents into an NTFS data-runlist
    /// (delta-encoded signed little-endian LCN + cluster length pairs + 0x00
    /// terminator). Rejects zero-length runs, >i64::MAX LCN deltas, and output
    /// buffer overflow. On success writes the byte count (including the 0x00
    /// terminator) to `out_written` and returns true.
    bool duetos_ntfs_encode_runlist(const u64* runs_lcn, const u64* runs_len, u32 run_count, u8* out_buf, u32 out_cap,
                                    u32* out_written);

    /// Stamp an NTFS Update Sequence Array (USA) into `buf[..buf_len]` before
    /// writing an MFT or INDX record to disk: writes each sector's original
    /// trailing 2 bytes into the USA save array at `usa_offset + 2`, writes
    /// `usn` at `usa_offset` and at the last 2 bytes of every `sector_size`
    /// sector. Rejects invalid geometry or out-of-bounds USA headers.
    bool duetos_ntfs_stamp_usa(u8* buf, u32 buf_len, u16 sector_size, u16 usa_offset, u16 usn);

    /// Case-insensitive NTFS ASCII name comparison between a UTF-16LE name slice
    /// (`a_utf16[..a_units]`, upcased over ASCII 'a'..'z' and BMP Latin via
    /// uppercase table where simple) and an ASCII name (`b_ascii[..b_len]`).
    /// Returns < 0 if a < b, 0 if equal, > 0 if a > b.
    i32 duetos_ntfs_compare_names_ascii_ci(const u16* a_utf16, u32 a_units, const u8* b_ascii, u32 b_len);

    /// Scan `bitmap[..bitmap_len]` starting at bit `start_bit` up to
    /// `total_bits` (exclusive, clamped to bitmap_len * 8) for the first zero
    /// bit. Writes the bit index to `out_bit` and returns true if found.
    bool duetos_ntfs_bitmap_find_free(const u8* bitmap, u32 bitmap_len, u64 total_bits, u64 start_bit, u64* out_bit);

    /// Set bit `bit_index` in `bitmap[..bitmap_len]` to 1. Returns false if
    /// `bitmap` is null or `bit_index` is out of range.
    bool duetos_ntfs_bitmap_set(u8* bitmap, u32 bitmap_len, u64 bit_index);

    /// Clear bit `bit_index` in `bitmap[..bitmap_len]` to 0. Returns false if
    /// `bitmap` is null or `bit_index` is out of range.
    bool duetos_ntfs_bitmap_clear(u8* bitmap, u32 bitmap_len, u64 bit_index);
}

} // namespace duetos::fs::ntfs
