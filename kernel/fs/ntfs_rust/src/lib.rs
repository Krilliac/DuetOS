//! DuetOS NTFS metadata walker.
//!
//! Production crate. Covers the boot-sector probe, the MFT
//! record header decode, the resident `$FILE_NAME` attribute walk,
//! and the runlist (mapping-pairs) decode for non-resident
//! attributes, all in safe Rust slice traversal. The C++ wrapper
//! in `kernel/fs/ntfs.cpp` delegates the boot-sector parse, the
//! MFT record header decode, and the filename extraction to this
//! crate; the UTF-16 to ASCII glyph filter still lives in C++
//! because it draws on `util::Utf16CpToSafeAscii`.
//!
//! Layer ownership:
//! - Rust: byte parsing, magic / signature / length sanity,
//!   runlist decode, mapping-pairs arithmetic.
//! - C++: block I/O, scratch buffers, per-volume registry,
//!   mount table, logging, UTF-16 → ASCII filter.

#![no_std]

use core::{ptr, slice};

/// Decoded NTFS boot-sector ("BIOS Parameter Block" + NTFS-specific
/// extension). Mirrors the on-disk layout the C++ caller hands to a
/// mount path.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DuetosNtfsBootSector {
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub _pad0: u8,
    pub total_sectors: u64,
    pub mft_lcn: u64,
    pub mft_mirror_lcn: u64,
    pub clusters_per_mft_record: i8,
    pub clusters_per_index_block: i8,
    pub _pad1: [u8; 2],
    pub volume_serial: u64,
    pub ok: u8,
    pub _pad2: [u8; 7],
}

/// MFT record header summary (the fixed prefix every "FILE" record
/// carries, plus the offset of the first attribute and the in-use /
/// directory flag bits the caller wants for enumeration).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DuetosNtfsMftRecordHeader {
    /// Offset (bytes from record start) of the first attribute.
    pub first_attribute_offset: u16,
    /// MFT-flag bits: bit 0 = in_use, bit 1 = is_directory.
    pub flags: u16,
    pub in_use: u8,
    pub is_directory: u8,
    pub _pad: [u8; 4],
    pub ok: u8,
    pub _pad2: [u8; 7],
}

/// A resident $FILE_NAME attribute's name slot. The C++ caller does
/// the UTF-16 → ASCII glyph filter itself (it owns the project's
/// `util::Utf16CpToSafeAscii`), so we hand back the UTF-16 byte
/// span as `(offset, length_in_code_units)` rather than copying.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DuetosNtfsFileNameSpan {
    /// Offset (bytes from record start) where the UTF-16 name begins.
    pub utf16_offset: u32,
    /// Length, in UTF-16 code units (not bytes).
    pub utf16_units: u8,
    pub _pad: [u8; 3],
    pub ok: u8,
    pub _pad2: [u8; 7],
}

/// A decoded runlist data run (LCN extent). The runlist on disk is
/// a sequence of "mapping pairs" of variable byte width; the C++
/// caller asks Rust to decode one entry at a time so the loop state
/// stays simple.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DuetosNtfsRunlistEntry {
    /// Length of this run, in clusters.
    pub length_clusters: u64,
    /// Logical cluster number of the first cluster, or 0 for a
    /// sparse run.
    pub lcn: u64,
    /// 1 if this run is sparse (no LCN field on disk).
    pub is_sparse: u8,
    pub _pad: [u8; 7],
    /// Bytes consumed by this run header on disk (so the caller
    /// can advance its cursor).
    pub bytes_consumed: u32,
    /// 1 on success, 0 on the end-of-runlist sentinel or a parse
    /// error.
    pub ok: u8,
    pub _pad2: [u8; 3],
}

const NTFS_OEM_ID: &[u8; 8] = b"NTFS    ";
const NTFS_FILE_RECORD_MAGIC: &[u8; 4] = b"FILE";
/// $FILE_NAME attribute type code.
pub const NTFS_ATTR_TYPE_FILE_NAME: u32 = 0x30;
/// Attribute list terminator.
pub const NTFS_ATTR_TYPE_END: u32 = 0xFFFF_FFFF;

unsafe fn slice_from_raw(ptr: *const u8, len: usize, _scope: &()) -> Option<&[u8]> {
    if ptr.is_null() || len > isize::MAX as usize {
        return None;
    }
    // SAFETY: FFI contract pins `ptr` as valid for `len` bytes
    // when non-null. The lifetime is bound to the FFI call frame —
    // we never store the slice past the call.
    Some(unsafe { slice::from_raw_parts(ptr, len) })
}

unsafe fn slice_from_raw_mut(ptr: *mut u8, len: usize, _scope: &mut ()) -> Option<&mut [u8]> {
    if ptr.is_null() || len > isize::MAX as usize {
        return None;
    }
    // SAFETY: FFI contract pins `ptr` as exclusively writable for `len` bytes
    // when non-null. The lifetime is bound to the FFI call frame.
    Some(unsafe { slice::from_raw_parts_mut(ptr, len) })
}

unsafe fn out_init<T: Default + Copy>(out: *mut T, _scope: &mut ()) -> Option<&mut T> {
    if out.is_null() {
        return None;
    }
    // SAFETY: FFI contract pins `out` as a writable T-sized region;
    // we never retain the pointer past the call.
    unsafe {
        ptr::write(out, T::default());
        Some(&mut *out)
    }
}

#[inline]
fn load_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn load_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn load_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

fn parse_boot_sector(buf: &[u8], out: &mut DuetosNtfsBootSector) -> bool {
    // NTFS boot sector is 512 bytes; we touch up through offset 0x50
    // + signature at the end. Require the full 512 bytes to make
    // future expansion (e.g. backup-boot-sector check) cheap.
    if buf.len() < 512 {
        return false;
    }
    if &buf[3..11] != NTFS_OEM_ID {
        return false;
    }
    if buf[510] != 0x55 || buf[511] != 0xAA {
        return false;
    }
    out.bytes_per_sector = load_u16_le(buf, 11);
    out.sectors_per_cluster = buf[13];
    out.total_sectors = load_u64_le(buf, 0x28);
    out.mft_lcn = load_u64_le(buf, 0x30);
    out.mft_mirror_lcn = load_u64_le(buf, 0x38);
    out.clusters_per_mft_record = buf[0x40] as i8;
    out.clusters_per_index_block = buf[0x44] as i8;
    out.volume_serial = load_u64_le(buf, 0x48);
    if !matches!(out.bytes_per_sector, 256 | 512 | 1024 | 2048 | 4096) {
        return false;
    }
    if !matches!(out.sectors_per_cluster, 1 | 2 | 4 | 8 | 16 | 32 | 64 | 128) {
        return false;
    }
    out.ok = 1;
    true
}

/// Decode the BPB-field `clusters_per_mft_record` into a byte size.
/// Positive: that many clusters per record. Negative N: record size
/// = 2^(-N). Returns 0 on out-of-range shift counts so the caller
/// can reject the layout.
pub fn decode_mft_record_size(raw: i8, bytes_per_cluster: u32) -> u32 {
    if raw == 0 {
        // 0 clusters per record is invalid — let the caller reject.
        return 0;
    }
    if raw > 0 {
        return (raw as u32).saturating_mul(bytes_per_cluster);
    }
    let shift = (-(raw as i32)) as u32;
    if shift >= 32 {
        return 0;
    }
    1u32 << shift
}

fn parse_mft_record_header(rec: &[u8], rec_size: usize, out: &mut DuetosNtfsMftRecordHeader) -> bool {
    // MFT record layout (NTFS on-disk format):
    //   [0..4]   "FILE" signature
    //   [0x14]   u16 first-attribute offset
    //   [0x16]   u16 flags (bit 0 in_use, bit 1 is_directory)
    if rec.len() < 0x18 || rec.len() < rec_size {
        return false;
    }
    if &rec[0..4] != NTFS_FILE_RECORD_MAGIC {
        return false;
    }
    let first_attr_off = load_u16_le(rec, 0x14);
    if first_attr_off as usize >= rec_size {
        return false;
    }
    let flags = load_u16_le(rec, 0x16);
    out.first_attribute_offset = first_attr_off;
    out.flags = flags;
    out.in_use = if flags & 0x1 != 0 { 1 } else { 0 };
    out.is_directory = if flags & 0x2 != 0 { 1 } else { 0 };
    out.ok = 1;
    true
}

/// Walk the attribute list in an MFT record and return the byte
/// span of the first resident $FILE_NAME attribute's UTF-16 name.
/// Returns `false` if no resident $FILE_NAME is present or the
/// attribute list is malformed.
fn find_resident_file_name(rec: &[u8], rec_size: usize, out: &mut DuetosNtfsFileNameSpan) -> bool {
    if rec.len() < rec_size || rec_size < 0x18 {
        return false;
    }
    let first_attr_off = load_u16_le(rec, 0x14) as usize;
    if first_attr_off < 0x18 || first_attr_off >= rec_size {
        return false;
    }
    let mut off = first_attr_off;
    // Attribute header layout (NTFS spec):
    //   +0  u32 type
    //   +4  u32 length (total bytes including header)
    //   +8  u8  non_resident (0 = resident, 1 = non-resident)
    //   +16 u32 resident value length
    //   +20 u16 resident value offset (from attribute start)
    while off + 8 <= rec_size {
        let ty = load_u32_le(rec, off);
        if ty == NTFS_ATTR_TYPE_END {
            return false;
        }
        let len = load_u32_le(rec, off + 4) as usize;
        if len < 0x10 || off.saturating_add(len) > rec_size {
            return false;
        }
        if ty == NTFS_ATTR_TYPE_FILE_NAME && rec[off + 8] == 0 {
            if len < 0x18 {
                return false;
            }
            let val_len = load_u32_le(rec, off + 0x10) as usize;
            let val_off = load_u16_le(rec, off + 0x14) as usize;
            // $FILE_NAME value layout has a 0x42-byte fixed prefix
            // before the UTF-16 name bytes. The name length field
            // (UTF-16 code units, u8) lives at +0x40 of the value.
            if val_len >= 0x42 && val_off >= 0x18 && val_off.saturating_add(val_len) <= len {
                let value_start = off + val_off;
                let value_end = value_start + val_len;
                let units = rec[value_start + 0x40];
                let utf16_off = value_start + 0x42;
                let utf16_bytes = (units as usize) * 2;
                if utf16_off.saturating_add(utf16_bytes) <= value_end {
                    out.utf16_offset = utf16_off as u32;
                    out.utf16_units = units;
                    out.ok = 1;
                    return true;
                }
            }
        }
        off += len;
    }
    false
}

/// Decode one mapping-pair runlist entry starting at `cursor`.
/// `prev_lcn` is the running absolute LCN — pass 0 for the first
/// entry. Returns `bytes_consumed = 1` and `ok = 0` on the
/// end-of-runlist terminator byte (the lone 0x00) so the caller
/// can detect it.
fn parse_runlist_entry(buf: &[u8], prev_lcn: u64, out: &mut DuetosNtfsRunlistEntry) -> bool {
    if buf.is_empty() {
        return false;
    }
    let header = buf[0];
    if header == 0 {
        // End-of-runlist terminator.
        out.bytes_consumed = 1;
        out.ok = 0;
        return true;
    }
    // Low nibble = byte width of the length field; high nibble =
    // byte width of the (signed) LCN delta.
    let len_bytes = (header & 0x0F) as usize;
    let lcn_bytes = ((header >> 4) & 0x0F) as usize;
    if len_bytes == 0 || len_bytes > 8 || lcn_bytes > 8 {
        return false;
    }
    let total = 1 + len_bytes + lcn_bytes;
    if buf.len() < total {
        return false;
    }
    // Length is an unsigned little-endian integer (must be non-zero).
    let mut length: u64 = 0;
    for i in 0..len_bytes {
        length |= (buf[1 + i] as u64) << (i * 8);
    }
    if length == 0 {
        return false;
    }
    // LCN delta is a signed little-endian integer (two's complement).
    // lcn_bytes == 0 indicates a sparse run (no LCN field on disk).
    let (lcn, is_sparse) = if lcn_bytes == 0 {
        (0u64, true)
    } else {
        let mut delta_u: u64 = 0;
        for i in 0..lcn_bytes {
            delta_u |= (buf[1 + len_bytes + i] as u64) << (i * 8);
        }
        // Sign-extend from `lcn_bytes` bytes. Guard `lcn_bytes < 8` so
        // an 8-byte signed delta never triggers a 64-bit shift overflow.
        let delta: i64 = if lcn_bytes < 8 {
            let bits = lcn_bytes * 8;
            let sign_bit = 1u64 << (bits - 1);
            if delta_u & sign_bit != 0 {
                (delta_u | (!0u64 << bits)) as i64
            } else {
                delta_u as i64
            }
        } else {
            delta_u as i64
        };
        let Some(new_lcn) = prev_lcn.checked_add_signed(delta) else {
            return false;
        };
        (new_lcn, false)
    };
    out.length_clusters = length;
    out.lcn = lcn;
    out.is_sparse = if is_sparse { 1 } else { 0 };
    out.bytes_consumed = total as u32;
    out.ok = 1;
    true
}

// ---------- FFI ----------

/// FFI: probe + parse an NTFS boot sector.
/// # Safety
///
/// Every non-null input pointer must remain readable for its paired length, and
/// every non-null output pointer must remain writable for its declared C type.
/// Input and output ranges must not alias for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn duetos_ntfs_parse_boot_sector(
    buf: *const u8,
    len: usize,
    out: *mut DuetosNtfsBootSector,
) -> bool {
    let mut out_scope = ();
    let Some(dst) = (unsafe { out_init(out, &mut out_scope) }) else {
        return false;
    };
    let buf_scope = ();
    let Some(slice) = (unsafe { slice_from_raw(buf, len, &buf_scope) }) else {
        return false;
    };
    parse_boot_sector(slice, dst)
}

/// FFI: decode `clusters_per_mft_record` into a byte size.
#[no_mangle]
pub extern "C" fn duetos_ntfs_decode_mft_record_size(raw: i8, bytes_per_cluster: u32) -> u32 {
    decode_mft_record_size(raw, bytes_per_cluster)
}

/// FFI: parse an MFT record header. `rec_size` is the on-disk
/// record size (typically 1024) so partial reads with trailing
/// scratch are bounded correctly.
/// # Safety
///
/// Every non-null input pointer must remain readable for its paired length, and
/// every non-null output pointer must remain writable for its declared C type.
/// Input and output ranges must not alias for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn duetos_ntfs_parse_mft_record_header(
    rec: *const u8,
    rec_len: usize,
    rec_size: usize,
    out: *mut DuetosNtfsMftRecordHeader,
) -> bool {
    let mut out_scope = ();
    let Some(dst) = (unsafe { out_init(out, &mut out_scope) }) else {
        return false;
    };
    let rec_scope = ();
    let Some(slice) = (unsafe { slice_from_raw(rec, rec_len, &rec_scope) }) else {
        return false;
    };
    parse_mft_record_header(slice, rec_size, dst)
}

/// FFI: locate the first resident $FILE_NAME attribute and report
/// the (offset, units) byte span of its UTF-16 name. The caller
/// does the UTF-16 → ASCII translation in its own code (in DuetOS,
/// `util::Utf16CpToSafeAscii`).
/// # Safety
///
/// Every non-null input pointer must remain readable for its paired length, and
/// every non-null output pointer must remain writable for its declared C type.
/// Input and output ranges must not alias for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn duetos_ntfs_find_resident_file_name(
    rec: *const u8,
    rec_len: usize,
    rec_size: usize,
    out: *mut DuetosNtfsFileNameSpan,
) -> bool {
    let mut out_scope = ();
    let Some(dst) = (unsafe { out_init(out, &mut out_scope) }) else {
        return false;
    };
    let rec_scope = ();
    let Some(slice) = (unsafe { slice_from_raw(rec, rec_len, &rec_scope) }) else {
        return false;
    };
    find_resident_file_name(slice, rec_size, dst)
}

/// FFI: decode one mapping-pair runlist entry. `prev_lcn` is the
/// running absolute LCN; pass 0 for the first call. On the
/// end-of-runlist terminator byte returns `bytes_consumed = 1`
/// and `ok = 0`; on a hard parse error returns `false`.
/// # Safety
///
/// Every non-null input pointer must remain readable for its paired length, and
/// every non-null output pointer must remain writable for its declared C type.
/// Input and output ranges must not alias for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn duetos_ntfs_parse_runlist_entry(
    buf: *const u8,
    len: usize,
    prev_lcn: u64,
    out: *mut DuetosNtfsRunlistEntry,
) -> bool {
    let mut out_scope = ();
    let Some(dst) = (unsafe { out_init(out, &mut out_scope) }) else {
        return false;
    };
    let buf_scope = ();
    let Some(slice) = (unsafe { slice_from_raw(buf, len, &buf_scope) }) else {
        return false;
    };
    parse_runlist_entry(slice, prev_lcn, dst)
}

#[inline]
fn signed_le_byte_width(delta: i64) -> usize {
    for bytes in 1..8usize {
        let bits = bytes * 8;
        let min = -(1i64 << (bits - 1));
        let max = (1i64 << (bits - 1)) - 1;
        if delta >= min && delta <= max {
            return bytes;
        }
    }
    8
}

#[inline]
fn unsigned_le_byte_width(val: u64) -> usize {
    if val == 0 {
        return 1;
    }
    8 - (val.leading_zeros() as usize / 8)
}

#[inline]
fn encode_run_step(lcn: u64, len: u64, prev_lcn: u64, out_buf: &mut [u8], pos: usize) -> Option<usize> {
    if len == 0 {
        return None;
    }
    let delta_i128 = (lcn as i128) - (prev_lcn as i128);
    if delta_i128 < (i64::MIN as i128) || delta_i128 > (i64::MAX as i128) {
        return None;
    }
    let delta = delta_i128 as i64;
    let len_bytes = unsigned_le_byte_width(len);
    // Never use lcn_bytes == 0 for non-sparse data runs (0 means sparse in NTFS).
    let lcn_bytes = signed_le_byte_width(delta);
    let entry_bytes = 1 + len_bytes + lcn_bytes;
    let after_entry = pos.checked_add(entry_bytes)?;
    // Reserve at least 1 byte for the 0x00 end-of-runlist terminator.
    if after_entry >= out_buf.len() {
        return None;
    }
    out_buf[pos] = ((lcn_bytes as u8) << 4) | (len_bytes as u8);
    let len_le = len.to_le_bytes();
    out_buf[pos + 1..pos + 1 + len_bytes].copy_from_slice(&len_le[..len_bytes]);
    let delta_le = (delta as u64).to_le_bytes();
    out_buf[pos + 1 + len_bytes..after_entry].copy_from_slice(&delta_le[..lcn_bytes]);
    Some(after_entry)
}

fn stamp_usa(buf: &mut [u8], sector_size: u16, usa_offset: u16, usn: u16) -> bool {
    let bps = sector_size as usize;
    if buf.len() < 0x18 || !bps.is_power_of_two() || bps < 256 {
        return false;
    }
    if usa_offset < 0x08 || !buf.len().is_multiple_of(bps) {
        return false;
    }
    let sectors = buf.len() / bps;
    if sectors == 0 {
        return false;
    }
    let usa_count = sectors + 1;
    let Ok(usa_count_u16) = u16::try_from(usa_count) else {
        return false;
    };
    let usa_off = usa_offset as usize;
    let Some(usa_bytes) = usa_count.checked_mul(2) else {
        return false;
    };
    let Some(usa_end) = usa_off.checked_add(usa_bytes) else {
        return false;
    };
    // USA save array must reside inside sector 0 before sector 0's tail word.
    if usa_end > buf.len() || usa_end > bps - 2 {
        return false;
    }

    buf[4..6].copy_from_slice(&usa_offset.to_le_bytes());
    buf[6..8].copy_from_slice(&usa_count_u16.to_le_bytes());
    let usn_le = usn.to_le_bytes();
    buf[usa_off..usa_off + 2].copy_from_slice(&usn_le);

    for s in 0..sectors {
        let tail = (s + 1) * bps - 2;
        let usa_entry = usa_off + 2 * (s + 1);
        buf[usa_entry] = buf[tail];
        buf[usa_entry + 1] = buf[tail + 1];
        buf[tail] = usn_le[0];
        buf[tail + 1] = usn_le[1];
    }
    true
}

#[inline]
fn fold_ascii_upper_u16(cp: u16) -> u16 {
    if (b'a' as u16..=b'z' as u16).contains(&cp) {
        cp - (b'a' as u16 - b'A' as u16)
    } else {
        cp
    }
}

fn bitmap_find_free(bitmap: &[u8], total_bits: u64, start_bit: u64, out_bit: &mut u64) -> bool {
    *out_bit = 0;
    let cap_bits = ((bitmap.len() as u64).saturating_mul(8)).min(total_bits);
    if start_bit >= cap_bits {
        return false;
    }
    let mut bit = start_bit;
    while bit < cap_bits {
        let byte_idx = (bit / 8) as usize;
        let b = bitmap[byte_idx];
        let bit_off = (bit % 8) as u32;
        let masked = b | ((1u8 << bit_off).wrapping_sub(1));
        if masked == 0xFF {
            bit = ((byte_idx as u64) + 1) * 8;
            continue;
        }
        let free_off = (!masked).trailing_zeros() as u64;
        let found = (byte_idx as u64) * 8 + free_off;
        if found >= cap_bits {
            return false;
        }
        *out_bit = found;
        return true;
    }
    false
}

fn bitmap_set(bitmap: &mut [u8], bit_index: u64) -> bool {
    let cap_bits = (bitmap.len() as u64).saturating_mul(8);
    if bit_index >= cap_bits {
        return false;
    }
    bitmap[(bit_index / 8) as usize] |= 1u8 << (bit_index % 8);
    true
}

fn bitmap_clear(bitmap: &mut [u8], bit_index: u64) -> bool {
    let cap_bits = (bitmap.len() as u64).saturating_mul(8);
    if bit_index >= cap_bits {
        return false;
    }
    bitmap[(bit_index / 8) as usize] &= !(1u8 << (bit_index % 8));
    true
}

/// FFI: encode `run_count` `(runs_lcn[i], runs_len[i])` cluster extents
/// into an NTFS mapping-pairs runlist (including the trailing `0x00`
/// terminator) inside `out_buf[..out_cap]`.
/// # Safety
///
/// When `run_count > 0`, `runs_lcn` and `runs_len` must be readable for
/// `run_count` `u64` entries. `out_buf` must be writable for `out_cap` bytes,
/// `out_written` must be writable for one `u32`, and output ranges must not
/// alias any input range.
#[no_mangle]
pub unsafe extern "C" fn duetos_ntfs_encode_runlist(
    runs_lcn: *const u64,
    runs_len: *const u64,
    run_count: u32,
    out_buf: *mut u8,
    out_cap: u32,
    out_written: *mut u32,
) -> bool {
    let mut written_scope = ();
    let Some(dst_written) = (unsafe { out_init(out_written, &mut written_scope) }) else {
        return false;
    };
    let mut buf_scope = ();
    let Some(out_slice) = (unsafe { slice_from_raw_mut(out_buf, out_cap as usize, &mut buf_scope) }) else {
        return false;
    };
    let count = run_count as usize;
    let Some(byte_span) = count.checked_mul(core::mem::size_of::<u64>()) else {
        return false;
    };
    if byte_span > isize::MAX as usize {
        return false;
    }
    if count > 0 && (runs_lcn.is_null() || runs_len.is_null()) {
        return false;
    }

    let mut pos: usize = 0;
    let mut prev_lcn: u64 = 0;
    for i in 0..count {
        // SAFETY: `count > 0` checked non-null; `i < count` within caller's `run_count` array.
        let lcn = unsafe { ptr::read_unaligned(runs_lcn.add(i)) };
        // SAFETY: `count > 0` checked non-null; `i < count` within caller's `run_count` array.
        let len = unsafe { ptr::read_unaligned(runs_len.add(i)) };
        let Some(after_entry) = encode_run_step(lcn, len, prev_lcn, out_slice, pos) else {
            return false;
        };
        pos = after_entry;
        prev_lcn = lcn;
    }
    if pos >= out_slice.len() {
        return false;
    }
    out_slice[pos] = 0x00;
    pos += 1;
    let Ok(written_u32) = u32::try_from(pos) else {
        return false;
    };
    *dst_written = written_u32;
    true
}

/// FFI: stamp an NTFS Update Sequence Array (USA) into `buf[..buf_len]`
/// before writing an MFT or INDX record.
/// # Safety
///
/// `buf` must be writable for `buf_len` bytes when non-null.
#[no_mangle]
pub unsafe extern "C" fn duetos_ntfs_stamp_usa(
    buf: *mut u8,
    buf_len: u32,
    sector_size: u16,
    usa_offset: u16,
    usn: u16,
) -> bool {
    let mut scope = ();
    let Some(slice) = (unsafe { slice_from_raw_mut(buf, buf_len as usize, &mut scope) }) else {
        return false;
    };
    stamp_usa(slice, sector_size, usa_offset, usn)
}

/// FFI: compare a UTF-16LE name `a_utf16[..a_units]` with an ASCII name
/// `b_ascii[..b_len]` using ASCII case-folding collation order.
/// # Safety
///
/// When `a_units > 0`, `a_utf16` must be readable for `a_units` `u16` units;
/// when `b_len > 0`, `b_ascii` must be readable for `b_len` bytes. Null
/// pointers with non-zero length are treated safely as empty slices.
#[no_mangle]
pub unsafe extern "C" fn duetos_ntfs_compare_names_ascii_ci(
    a_utf16: *const u16,
    a_units: u32,
    b_ascii: *const u8,
    b_len: u32,
) -> i32 {
    let a_max = (isize::MAX as usize) / core::mem::size_of::<u16>();
    let a_count = if a_utf16.is_null() || (a_units as usize) > a_max {
        0
    } else {
        a_units as usize
    };
    let b_scope = ();
    let b_slice = if b_len == 0 {
        &[]
    } else {
        (unsafe { slice_from_raw(b_ascii, b_len as usize, &b_scope) }).unwrap_or(&[])
    };

    let common = a_count.min(b_slice.len());
    for (i, &b_raw) in b_slice.iter().enumerate().take(common) {
        // SAFETY: `i < a_count` checks non-null `a_utf16` within `a_units` bounds.
        let a_cp = fold_ascii_upper_u16(unsafe { ptr::read_unaligned(a_utf16.add(i)) });
        let b_cp = fold_ascii_upper_u16(b_raw as u16);
        if a_cp != b_cp {
            return if a_cp < b_cp { -1 } else { 1 };
        }
    }
    if a_count == b_slice.len() {
        0
    } else if a_count < b_slice.len() {
        -1
    } else {
        1
    }
}

/// FFI: locate the lowest zero bit >= `start_bit` and < `total_bits` inside
/// `bitmap[..bitmap_len]`.
/// # Safety
///
/// `bitmap` must be readable for `bitmap_len` bytes, `out_bit` must be writable
/// for one `u64`, and `out_bit` must not alias `bitmap`.
#[no_mangle]
pub unsafe extern "C" fn duetos_ntfs_bitmap_find_free(
    bitmap: *const u8,
    bitmap_len: u32,
    total_bits: u64,
    start_bit: u64,
    out_bit: *mut u64,
) -> bool {
    let mut out_scope = ();
    let Some(dst) = (unsafe { out_init(out_bit, &mut out_scope) }) else {
        return false;
    };
    let bm_scope = ();
    let Some(slice) = (unsafe { slice_from_raw(bitmap, bitmap_len as usize, &bm_scope) }) else {
        return false;
    };
    bitmap_find_free(slice, total_bits, start_bit, dst)
}

/// FFI: set bit `bit_index` inside `bitmap[..bitmap_len]`.
/// # Safety
///
/// `bitmap` must be writable for `bitmap_len` bytes when non-null.
#[no_mangle]
pub unsafe extern "C" fn duetos_ntfs_bitmap_set(bitmap: *mut u8, bitmap_len: u32, bit_index: u64) -> bool {
    let mut scope = ();
    let Some(slice) = (unsafe { slice_from_raw_mut(bitmap, bitmap_len as usize, &mut scope) }) else {
        return false;
    };
    bitmap_set(slice, bit_index)
}

/// FFI: clear bit `bit_index` inside `bitmap[..bitmap_len]`.
/// # Safety
///
/// `bitmap` must be writable for `bitmap_len` bytes when non-null.
#[no_mangle]
pub unsafe extern "C" fn duetos_ntfs_bitmap_clear(bitmap: *mut u8, bitmap_len: u32, bit_index: u64) -> bool {
    let mut scope = ();
    let Some(slice) = (unsafe { slice_from_raw_mut(bitmap, bitmap_len as usize, &mut scope) }) else {
        return false;
    };
    bitmap_clear(slice, bit_index)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_ntfs_boot_sector(bps: u16, spc: u8) -> [u8; 512] {
        let mut buf = [0u8; 512];
        buf[3..11].copy_from_slice(NTFS_OEM_ID);
        buf[11..13].copy_from_slice(&bps.to_le_bytes());
        buf[13] = spc;
        buf[0x28..0x30].copy_from_slice(&0x0010_0000u64.to_le_bytes());
        buf[0x30..0x38].copy_from_slice(&0x4u64.to_le_bytes());
        buf[0x38..0x40].copy_from_slice(&0x8u64.to_le_bytes());
        buf[0x40] = 0xF6_u8 as i8 as u8; // -10 → record size = 1024
        buf[0x44] = 0x01;
        buf[0x48..0x50].copy_from_slice(&0xDEAD_BEEF_CAFE_BABEu64.to_le_bytes());
        buf[510] = 0x55;
        buf[511] = 0xAA;
        buf
    }

    #[test]
    fn ntfs_valid_boot_sector_parses() {
        let buf = make_ntfs_boot_sector(512, 8);
        let mut out = DuetosNtfsBootSector::default();
        assert!(parse_boot_sector(&buf, &mut out));
        assert_eq!(out.bytes_per_sector, 512);
        assert_eq!(out.sectors_per_cluster, 8);
        assert_eq!(out.total_sectors, 0x0010_0000);
        assert_eq!(out.mft_lcn, 4);
        assert_eq!(out.volume_serial, 0xDEAD_BEEF_CAFE_BABE);
        assert_eq!(out.ok, 1);
    }

    #[test]
    fn ntfs_bad_oem_rejects() {
        let mut buf = make_ntfs_boot_sector(512, 8);
        buf[3] = b'X';
        let mut out = DuetosNtfsBootSector::default();
        assert!(!parse_boot_sector(&buf, &mut out));
    }

    #[test]
    fn ntfs_missing_mbr_signature_rejects() {
        let mut buf = make_ntfs_boot_sector(512, 8);
        buf[510] = 0;
        let mut out = DuetosNtfsBootSector::default();
        assert!(!parse_boot_sector(&buf, &mut out));
    }

    #[test]
    fn ntfs_bad_sector_size_rejects() {
        let buf = make_ntfs_boot_sector(123, 8);
        let mut out = DuetosNtfsBootSector::default();
        assert!(!parse_boot_sector(&buf, &mut out));
    }

    #[test]
    fn ntfs_bad_sectors_per_cluster_rejects() {
        let buf = make_ntfs_boot_sector(512, 7);
        let mut out = DuetosNtfsBootSector::default();
        assert!(!parse_boot_sector(&buf, &mut out));
    }

    #[test]
    fn ntfs_too_short_rejects() {
        let buf = [0u8; 100];
        let mut out = DuetosNtfsBootSector::default();
        assert!(!parse_boot_sector(&buf, &mut out));
    }

    // ---- MFT record size decoder ----

    #[test]
    fn mft_record_size_negative_is_power_of_two() {
        // -10 → 2^10 = 1024 (the typical NTFS value).
        assert_eq!(decode_mft_record_size(-10, 4096), 1024);
        // -12 → 4096.
        assert_eq!(decode_mft_record_size(-12, 4096), 4096);
    }

    #[test]
    fn mft_record_size_positive_is_cluster_multiple() {
        // Positive 2 with 4 KiB clusters → 8 KiB record.
        assert_eq!(decode_mft_record_size(2, 4096), 8192);
        assert_eq!(decode_mft_record_size(1, 1024), 1024);
    }

    #[test]
    fn mft_record_size_zero_returns_zero() {
        // 0 is technically "0 clusters per record" — kernel rejects.
        assert_eq!(decode_mft_record_size(0, 4096), 0);
    }

    // ---- MFT record header parser ----

    fn make_mft_record(in_use: bool, is_dir: bool) -> [u8; 1024] {
        let mut rec = [0u8; 1024];
        rec[0..4].copy_from_slice(NTFS_FILE_RECORD_MAGIC);
        // Update Sequence Array placeholder.
        rec[4..6].copy_from_slice(&0x002Au16.to_le_bytes()); // USA offset
        rec[6..8].copy_from_slice(&0x0003u16.to_le_bytes()); // USA size
                                                             // First-attribute offset.
        rec[0x14..0x16].copy_from_slice(&0x0038u16.to_le_bytes());
        // Flags.
        let mut flags: u16 = 0;
        if in_use {
            flags |= 0x1;
        }
        if is_dir {
            flags |= 0x2;
        }
        rec[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
        // Place a $FILE_NAME attribute at offset 0x38.
        let attr_off = 0x38;
        // type = 0x30
        rec[attr_off..attr_off + 4].copy_from_slice(&NTFS_ATTR_TYPE_FILE_NAME.to_le_bytes());
        // Attribute length: must cover val_off (24) + val_len
        // ($FN fixed prefix 0x42 + 5 UTF-16 units = 76) = 100.
        let attr_len: u32 = 104;
        rec[attr_off + 4..attr_off + 8].copy_from_slice(&attr_len.to_le_bytes());
        rec[attr_off + 8] = 0; // resident
                               // Value length (resident).
        let val_len: u32 = 0x42 + 10;
        rec[attr_off + 0x10..attr_off + 0x14].copy_from_slice(&val_len.to_le_bytes());
        // Value offset (from attribute start) — put it right after the
        // resident header at 24 bytes in.
        let val_off: u16 = 24;
        rec[attr_off + 0x14..attr_off + 0x16].copy_from_slice(&val_off.to_le_bytes());
        // $FILE_NAME body — name_length at +0x40.
        let body = attr_off + val_off as usize;
        rec[body + 0x40] = 5; // 5 UTF-16 code units
                              // UTF-16: "DUETS"
        let name = "DUETS";
        for (i, ch) in name.chars().enumerate() {
            let u = ch as u16;
            rec[body + 0x42 + i * 2..body + 0x42 + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        // Attribute list terminator.
        let term_off = attr_off + attr_len as usize;
        rec[term_off..term_off + 4].copy_from_slice(&NTFS_ATTR_TYPE_END.to_le_bytes());
        rec
    }

    #[test]
    fn mft_record_header_parses() {
        let rec = make_mft_record(true, false);
        let mut hdr = DuetosNtfsMftRecordHeader::default();
        assert!(parse_mft_record_header(&rec, 1024, &mut hdr));
        assert_eq!(hdr.first_attribute_offset, 0x38);
        assert_eq!(hdr.in_use, 1);
        assert_eq!(hdr.is_directory, 0);
        assert_eq!(hdr.ok, 1);
    }

    #[test]
    fn mft_record_header_dir_flag() {
        let rec = make_mft_record(true, true);
        let mut hdr = DuetosNtfsMftRecordHeader::default();
        assert!(parse_mft_record_header(&rec, 1024, &mut hdr));
        assert_eq!(hdr.is_directory, 1);
    }

    #[test]
    fn mft_record_header_bad_magic_rejects() {
        let mut rec = make_mft_record(true, false);
        rec[0] = b'X';
        let mut hdr = DuetosNtfsMftRecordHeader::default();
        assert!(!parse_mft_record_header(&rec, 1024, &mut hdr));
    }

    #[test]
    fn mft_record_header_truncated_rejects() {
        let rec = [0u8; 8];
        let mut hdr = DuetosNtfsMftRecordHeader::default();
        assert!(!parse_mft_record_header(&rec, 1024, &mut hdr));
    }

    // ---- Resident $FILE_NAME walker ----

    #[test]
    fn file_name_walker_finds_name() {
        let rec = make_mft_record(true, false);
        let mut span = DuetosNtfsFileNameSpan::default();
        assert!(find_resident_file_name(&rec, 1024, &mut span));
        assert_eq!(span.utf16_units, 5);
        // Verify the UTF-16 bytes match "DUETS".
        let off = span.utf16_offset as usize;
        let units = span.utf16_units as usize;
        let mut decoded = [0u16; 5];
        for i in 0..units {
            decoded[i] = load_u16_le(&rec, off + i * 2);
        }
        assert_eq!(
            decoded,
            [b'D' as u16, b'U' as u16, b'E' as u16, b'T' as u16, b'S' as u16]
        );
    }

    #[test]
    fn file_name_walker_skips_other_attrs() {
        let mut rec = make_mft_record(true, false);
        // Put a fake $STANDARD_INFORMATION attribute (type 0x10) at
        // offset 0x38 instead, pushing $FILE_NAME to 0x60.
        let attr_off = 0x38;
        rec[attr_off..attr_off + 4].copy_from_slice(&0x10u32.to_le_bytes());
        let attr_len: u32 = 40;
        rec[attr_off + 4..attr_off + 8].copy_from_slice(&attr_len.to_le_bytes());
        rec[attr_off + 8] = 0; // resident
                               // Now place $FILE_NAME at 0x60.
        let fn_off = 0x60;
        rec[fn_off..fn_off + 4].copy_from_slice(&NTFS_ATTR_TYPE_FILE_NAME.to_le_bytes());
        // val_off (24) + $FN fixed prefix 0x42 + 3 UTF-16 units (6)
        // = 96; round up to 104 for headroom.
        let fn_len: u32 = 104;
        rec[fn_off + 4..fn_off + 8].copy_from_slice(&fn_len.to_le_bytes());
        rec[fn_off + 8] = 0;
        let fn_val_len: u32 = 0x42 + 6;
        rec[fn_off + 0x10..fn_off + 0x14].copy_from_slice(&fn_val_len.to_le_bytes());
        let fn_val_off: u16 = 24;
        rec[fn_off + 0x14..fn_off + 0x16].copy_from_slice(&fn_val_off.to_le_bytes());
        let body = fn_off + fn_val_off as usize;
        rec[body + 0x40] = 3;
        for (i, ch) in "AB.".chars().enumerate() {
            let u = ch as u16;
            rec[body + 0x42 + i * 2..body + 0x42 + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        // Terminator.
        let term_off = fn_off + fn_len as usize;
        rec[term_off..term_off + 4].copy_from_slice(&NTFS_ATTR_TYPE_END.to_le_bytes());

        let mut span = DuetosNtfsFileNameSpan::default();
        assert!(find_resident_file_name(&rec, 1024, &mut span));
        assert_eq!(span.utf16_units, 3);
    }

    #[test]
    fn file_name_walker_returns_false_when_absent() {
        let mut rec = [0u8; 1024];
        rec[0..4].copy_from_slice(NTFS_FILE_RECORD_MAGIC);
        rec[0x14..0x16].copy_from_slice(&0x0038u16.to_le_bytes());
        // Single attribute, type END.
        let attr_off = 0x38;
        rec[attr_off..attr_off + 4].copy_from_slice(&NTFS_ATTR_TYPE_END.to_le_bytes());
        let mut span = DuetosNtfsFileNameSpan::default();
        assert!(!find_resident_file_name(&rec, 1024, &mut span));
    }

    // ---- Runlist parser ----

    #[test]
    fn runlist_single_run() {
        // header 0x21: 1-byte length, 2-byte LCN delta.
        // length = 0x10 (16 clusters), LCN delta = 0x0014 = 20.
        let buf = [0x21u8, 0x10, 0x14, 0x00];
        let mut e = DuetosNtfsRunlistEntry::default();
        assert!(parse_runlist_entry(&buf, 0, &mut e));
        assert_eq!(e.length_clusters, 16);
        assert_eq!(e.lcn, 20);
        assert_eq!(e.is_sparse, 0);
        assert_eq!(e.bytes_consumed, 4);
        assert_eq!(e.ok, 1);
    }

    #[test]
    fn runlist_sparse_run() {
        // Sparse: lcn_bytes = 0 (high nibble 0); length = 0x05.
        let buf = [0x01u8, 0x05];
        let mut e = DuetosNtfsRunlistEntry::default();
        assert!(parse_runlist_entry(&buf, 100, &mut e));
        assert_eq!(e.length_clusters, 5);
        assert_eq!(e.is_sparse, 1);
        assert_eq!(e.bytes_consumed, 2);
    }

    #[test]
    fn runlist_negative_delta() {
        // header 0x11: 1-byte length, 1-byte signed LCN delta.
        // length = 0x05, delta = 0xFF = -1.
        let buf = [0x11u8, 0x05, 0xFF];
        let mut e = DuetosNtfsRunlistEntry::default();
        assert!(parse_runlist_entry(&buf, 100, &mut e));
        assert_eq!(e.length_clusters, 5);
        // 100 + (-1) = 99.
        assert_eq!(e.lcn, 99);
        assert_eq!(e.bytes_consumed, 3);
    }

    #[test]
    fn runlist_end_terminator() {
        let buf = [0u8];
        let mut e = DuetosNtfsRunlistEntry::default();
        assert!(parse_runlist_entry(&buf, 0, &mut e));
        assert_eq!(e.bytes_consumed, 1);
        assert_eq!(e.ok, 0);
    }

    #[test]
    fn runlist_truncated_rejects() {
        // Claims 4-byte length but only 2 bytes follow.
        let buf = [0x04u8, 0x01, 0x02];
        let mut e = DuetosNtfsRunlistEntry::default();
        assert!(!parse_runlist_entry(&buf, 0, &mut e));
    }

    #[test]
    fn runlist_oversized_field_rejects() {
        // header 0x99: 9-byte length, 9-byte LCN — both > 8.
        let buf = [0x99u8, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut e = DuetosNtfsRunlistEntry::default();
        assert!(!parse_runlist_entry(&buf, 0, &mut e));
    }

    #[test]
    fn runlist_8byte_negative_delta_does_not_overflow_shift() {
        // header 0x81: 1-byte length (4), 8-byte signed LCN delta (-10).
        let mut buf = [0u8; 10];
        buf[0] = 0x81;
        buf[1] = 4;
        buf[2..10].copy_from_slice(&(-10i64).to_le_bytes());
        let mut e = DuetosNtfsRunlistEntry::default();
        assert!(parse_runlist_entry(&buf, 50, &mut e));
        assert_eq!(e.length_clusters, 4);
        assert_eq!(e.lcn, 40);
        assert_eq!(e.is_sparse, 0);
        assert_eq!(e.bytes_consumed, 10);
        assert_eq!(e.ok, 1);
    }

    #[test]
    fn runlist_negative_resulting_lcn_rejects() {
        // prev_lcn = 5, delta = -10 -> underflow must reject.
        let buf = [0x11u8, 0x04, 0xF6];
        let mut e = DuetosNtfsRunlistEntry::default();
        assert!(!parse_runlist_entry(&buf, 5, &mut e));
    }

    #[test]
    fn runlist_zero_length_rejects() {
        let buf = [0x11u8, 0x00, 0x05];
        let mut e = DuetosNtfsRunlistEntry::default();
        assert!(!parse_runlist_entry(&buf, 0, &mut e));
    }

    #[test]
    fn file_name_walker_rejects_short_attr_header_without_panic() {
        // Crafted $FILE_NAME attribute whose total length is only 16 bytes
        // (< 0x18 resident header) right at the end of the MFT record.
        let mut rec = [0u8; 1024];
        rec[0..4].copy_from_slice(NTFS_FILE_RECORD_MAGIC);
        let attr_off = 1024 - 16;
        rec[0x14..0x16].copy_from_slice(&(attr_off as u16).to_le_bytes());
        rec[attr_off..attr_off + 4].copy_from_slice(&NTFS_ATTR_TYPE_FILE_NAME.to_le_bytes());
        rec[attr_off + 4..attr_off + 8].copy_from_slice(&16u32.to_le_bytes());
        rec[attr_off + 8] = 0; // resident
        let mut span = DuetosNtfsFileNameSpan::default();
        assert!(!find_resident_file_name(&rec, 1024, &mut span));
    }

    #[test]
    fn file_name_walker_rejects_name_exceeding_val_len() {
        let mut rec = make_mft_record(true, false);
        // Set name_length to 200 UTF-16 units (400 bytes), far beyond val_len (0x42 + 10).
        let body = 0x38 + 24;
        rec[body + 0x40] = 200;
        let mut span = DuetosNtfsFileNameSpan::default();
        assert!(!find_resident_file_name(&rec, 1024, &mut span));
    }

    #[test]
    fn mft_record_size_rejects_large_negative_shift_without_mask_wrap() {
        // Previously `(-(raw as i32) as u32) & 0x3F` wrapped -128 -> shift 0 (1),
        // -65 -> shift 1 (2), and -74 -> shift 10 (1024, forged valid size!).
        assert_eq!(decode_mft_record_size(-128, 4096), 0);
        assert_eq!(decode_mft_record_size(-74, 4096), 0);
        assert_eq!(decode_mft_record_size(-65, 4096), 0);
        assert_eq!(decode_mft_record_size(-32, 4096), 0);
        assert_eq!(decode_mft_record_size(-10, 4096), 1024);
    }

    #[test]
    fn encode_runlist_round_trips_positive_negative_and_zero_delta_runs() {
        let lcn = [0u64, 500, 200, 1000, 199];
        let len = [1u64, 128, 3, 256, 0x1_0001];
        let mut buf = [0u8; 64];
        let mut written = 0u32;
        assert!(unsafe {
            duetos_ntfs_encode_runlist(
                lcn.as_ptr(),
                len.as_ptr(),
                lcn.len() as u32,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut written,
            )
        });
        assert!(written > 1 && (written as usize) <= buf.len());

        let mut off = 0usize;
        let mut prev = 0u64;
        for i in 0..lcn.len() {
            let mut e = DuetosNtfsRunlistEntry::default();
            assert!(parse_runlist_entry(&buf[off..written as usize], prev, &mut e));
            assert_eq!(e.ok, 1);
            assert_eq!(e.is_sparse, 0);
            assert_eq!(e.lcn, lcn[i]);
            assert_eq!(e.length_clusters, len[i]);
            prev = e.lcn;
            off += e.bytes_consumed as usize;
        }
        let mut term = DuetosNtfsRunlistEntry::default();
        assert!(parse_runlist_entry(&buf[off..written as usize], prev, &mut term));
        assert_eq!(term.ok, 0);
        assert_eq!(term.bytes_consumed, 1);
        assert_eq!(off + 1, written as usize);
    }

    #[test]
    fn encode_runlist_handles_zero_runs_and_delta_boundaries() {
        let mut buf = [0u8; 64];
        let mut written = 99u32;
        assert!(unsafe {
            duetos_ntfs_encode_runlist(
                ptr::null(),
                ptr::null(),
                0,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut written,
            )
        });
        assert_eq!(written, 1);
        assert_eq!(buf[0], 0x00);

        // Delta boundary values: +127 (1 byte), +128 -> 255 (+128 -> 2 bytes), -128 -> 127 (1 byte), -129 -> -2 (2 bytes)
        let lcn = [127u64, 255, 127, 0u64];
        let len = [1u64, 1, 1, 1];
        assert!(unsafe {
            duetos_ntfs_encode_runlist(
                lcn.as_ptr(),
                len.as_ptr(),
                lcn.len() as u32,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut written,
            )
        });
        let mut off = 0usize;
        let mut prev = 0u64;
        for i in 0..lcn.len() {
            let mut e = DuetosNtfsRunlistEntry::default();
            assert!(parse_runlist_entry(&buf[off..written as usize], prev, &mut e));
            assert_eq!(e.ok, 1);
            assert_eq!(e.lcn, lcn[i]);
            prev = e.lcn;
            off += e.bytes_consumed as usize;
        }

        // Exact i64::MAX delta succeeds and round-trips cleanly.
        let max_lcn = [i64::MAX as u64];
        let max_len = [1u64];
        assert!(unsafe {
            duetos_ntfs_encode_runlist(
                max_lcn.as_ptr(),
                max_len.as_ptr(),
                1,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut written,
            )
        });
        let mut e = DuetosNtfsRunlistEntry::default();
        assert!(parse_runlist_entry(&buf[..written as usize], 0, &mut e));
        assert_eq!(e.ok, 1);
        assert_eq!(e.lcn, i64::MAX as u64);
    }

    #[test]
    fn encode_runlist_rejects_zero_cluster_overflow_and_oversized_deltas() {
        let mut buf = [0u8; 32];
        let mut written = 99u32;

        // Zero cluster run rejected.
        let lcn_z = [10u64, 20];
        let len_z = [5u64, 0];
        assert!(!unsafe {
            duetos_ntfs_encode_runlist(lcn_z.as_ptr(), len_z.as_ptr(), 2, buf.as_mut_ptr(), 32, &mut written)
        });
        assert_eq!(written, 0);

        // Delta > i64::MAX rejected.
        let lcn_big = [(i64::MAX as u64) + 1];
        let len_big = [1u64];
        assert!(!unsafe {
            duetos_ntfs_encode_runlist(
                lcn_big.as_ptr(),
                len_big.as_ptr(),
                1,
                buf.as_mut_ptr(),
                32,
                &mut written,
            )
        });
        assert_eq!(written, 0);

        // Delta < i64::MIN rejected (jumping backward by > |i64::MIN|).
        let lcn3 = [i64::MAX as u64, u64::MAX, 0];
        let len3 = [1u64, 1, 1];
        assert!(!unsafe {
            duetos_ntfs_encode_runlist(lcn3.as_ptr(), len3.as_ptr(), 3, buf.as_mut_ptr(), 32, &mut written)
        });
        assert_eq!(written, 0);

        // Buffer overflow (insufficient room even for terminator).
        let small_lcn = [10u64];
        let small_len = [2u64];
        assert!(!unsafe {
            duetos_ntfs_encode_runlist(
                small_lcn.as_ptr(),
                small_len.as_ptr(),
                1,
                buf.as_mut_ptr(),
                3,
                &mut written,
            )
        });
        assert_eq!(written, 0);

        // Null pointers rejected cleanly.
        assert!(!unsafe {
            duetos_ntfs_encode_runlist(ptr::null(), small_len.as_ptr(), 1, buf.as_mut_ptr(), 32, &mut written)
        });
    }

    #[test]
    fn stamp_usa_round_trips_with_fixup_inverse_and_validates_bounds() {
        let mut rec = [0xAAu8; 1024];
        rec[0..4].copy_from_slice(b"FILE");
        // Sector tails contain distinct payload bytes before USA stamping.
        rec[510] = 0x12;
        rec[511] = 0x34;
        rec[1022] = 0x56;
        rec[1023] = 0x78;

        assert!(unsafe { duetos_ntfs_stamp_usa(rec.as_mut_ptr(), 1024, 512, 0x30, 0x0007) });
        assert_eq!(load_u16_le(&rec, 4), 0x30);
        assert_eq!(load_u16_le(&rec, 6), 3);
        assert_eq!(load_u16_le(&rec, 0x30), 0x0007);
        assert_eq!(rec[510], 0x07);
        assert_eq!(rec[511], 0x00);
        assert_eq!(rec[1022], 0x07);
        assert_eq!(rec[1023], 0x00);
        assert_eq!(rec[0x32], 0x12);
        assert_eq!(rec[0x33], 0x34);
        assert_eq!(rec[0x34], 0x56);
        assert_eq!(rec[0x35], 0x78);

        // Simulated inverse fixup check matching ApplyUsaFixup.
        let sectors = (load_u16_le(&rec, 6) - 1) as usize;
        let usa_off = load_u16_le(&rec, 4) as usize;
        let usn = load_u16_le(&rec, usa_off);
        for s in 0..sectors {
            let tail = (s + 1) * 512 - 2;
            assert_eq!(load_u16_le(&rec, tail), usn);
            rec[tail] = rec[usa_off + 2 * (s + 1)];
            rec[tail + 1] = rec[usa_off + 2 * (s + 1) + 1];
        }
        assert_eq!((rec[510], rec[511], rec[1022], rec[1023]), (0x12, 0x34, 0x56, 0x78));

        // Reject invalid sector sizes, unaligned buffer lengths, and overlapping USA headers.
        assert!(!unsafe { duetos_ntfs_stamp_usa(rec.as_mut_ptr(), 1024, 513, 0x30, 1) });
        assert!(!unsafe { duetos_ntfs_stamp_usa(rec.as_mut_ptr(), 1024, 128, 0x30, 1) });
        assert!(!unsafe { duetos_ntfs_stamp_usa(rec.as_mut_ptr(), 1000, 512, 0x30, 1) });
        assert!(!unsafe { duetos_ntfs_stamp_usa(rec.as_mut_ptr(), 1024, 512, 0x06, 1) });
        assert!(!unsafe { duetos_ntfs_stamp_usa(rec.as_mut_ptr(), 1024, 512, 506, 1) });
        assert!(!unsafe { duetos_ntfs_stamp_usa(ptr::null_mut(), 1024, 512, 0x30, 1) });
    }

    #[test]
    fn compare_names_ascii_ci_orders_and_handles_edge_inputs() {
        let k = [
            b'K' as u16,
            b'e' as u16,
            b'r' as u16,
            b'n' as u16,
            b'e' as u16,
            b'l' as u16,
        ];
        assert_eq!(
            unsafe { duetos_ntfs_compare_names_ascii_ci(k.as_ptr(), 6, b"KERNEL".as_ptr(), 6) },
            0
        );
        assert_eq!(
            unsafe { duetos_ntfs_compare_names_ascii_ci(k.as_ptr(), 6, b"kernel".as_ptr(), 6) },
            0
        );
        assert!(unsafe { duetos_ntfs_compare_names_ascii_ci(k.as_ptr(), 6, b"KERNELS".as_ptr(), 7) } < 0);
        assert!(unsafe { duetos_ntfs_compare_names_ascii_ci(k.as_ptr(), 6, b"KERNE".as_ptr(), 5) } > 0);
        assert!(unsafe { duetos_ntfs_compare_names_ascii_ci(k.as_ptr(), 6, b"kerneM".as_ptr(), 6) } < 0);
        assert_eq!(
            unsafe { duetos_ntfs_compare_names_ascii_ci(ptr::null(), 0, ptr::null(), 0) },
            0
        );
        assert!(unsafe { duetos_ntfs_compare_names_ascii_ci(ptr::null(), 4, b"a".as_ptr(), 1) } < 0);
    }

    #[test]
    fn bitmap_find_set_clear_respect_start_bit_and_limits() {
        let mut bm = [0u8; 4]; // 32 bits
        for b in 0..24u64 {
            assert!(unsafe { duetos_ntfs_bitmap_set(bm.as_mut_ptr(), 4, b) });
        }
        let mut bit = 999u64;
        assert!(unsafe { duetos_ntfs_bitmap_find_free(bm.as_ptr(), 4, 32, 0, &mut bit) });
        assert_eq!(bit, 24);

        // Even if system bits below 24 are zero, start_bit=24 never hands them out.
        bm[0] = 0;
        assert!(unsafe { duetos_ntfs_bitmap_find_free(bm.as_ptr(), 4, 32, 24, &mut bit) });
        assert_eq!(bit, 24);

        // Set 24, verify next free is 25; test non-byte-aligned start_bit.
        assert!(unsafe { duetos_ntfs_bitmap_set(bm.as_mut_ptr(), 4, 24) });
        assert!(unsafe { duetos_ntfs_bitmap_find_free(bm.as_ptr(), 4, 32, 24, &mut bit) });
        assert_eq!(bit, 25);
        assert!(unsafe { duetos_ntfs_bitmap_find_free(bm.as_ptr(), 4, 32, 26, &mut bit) });
        assert_eq!(bit, 26);

        // total_bits cap narrower than bitmap_len * 8 reports exhausted cleanly.
        assert!(!unsafe { duetos_ntfs_bitmap_find_free(bm.as_ptr(), 4, 25, 24, &mut bit) });

        // Clear bit 24 and re-acquire it; out-of-range operations return false.
        assert!(unsafe { duetos_ntfs_bitmap_clear(bm.as_mut_ptr(), 4, 24) });
        assert!(unsafe { duetos_ntfs_bitmap_find_free(bm.as_ptr(), 4, 25, 24, &mut bit) });
        assert_eq!(bit, 24);
        assert!(!unsafe { duetos_ntfs_bitmap_set(bm.as_mut_ptr(), 4, 32) });
        assert!(!unsafe { duetos_ntfs_bitmap_clear(bm.as_mut_ptr(), 4, 32) });
        assert!(!unsafe { duetos_ntfs_bitmap_set(ptr::null_mut(), 4, 0) });
    }
}
