//! DuetOS Intel VT-d DMAR (DMA Remapping Reporting) ACPI-table parser.
//!
//! The DMAR table is the firmware's description of every IOMMU in
//! the system + the reserved memory regions that must be identity-
//! mapped through them. Layout (Intel VT-d spec §8.1):
//!
//!   bytes 0..35    : standard 36-byte ACPI SDT header (signature
//!                    "DMAR" + length + checksum + ...)
//!   byte  36       : Host Address Width (HAW) — physical-address
//!                    width supported by the IOMMU on this platform.
//!                    `HAW + 1` is the number of bits the IOMMU
//!                    contexts must cover (39 = 40-bit / 1 TB,
//!                    48 = 49-bit / 512 TB, etc.).
//!   byte  37       : flags — bit 0 INTR_REMAP, bit 1 X2APIC_OPT_OUT,
//!                    bit 2 DMA_CTRL_PLATFORM_OPT_IN.
//!   bytes 38..47   : reserved.
//!   bytes 48..     : array of variable-length remapping structures.
//!
//! Each remapping structure starts with a 4-byte common header:
//!   bytes 0..1 : type (LE16)  — 0=DRHD, 1=RMRR, 2=ATSR, 3=RHSA,
//!                                4=ANDD, 5=SATC.
//!   bytes 2..3 : length (LE16, includes the 4-byte header).
//!
//! DRHD (DMA Remapping Hardware Unit Definition):
//!   bytes 0..3   : common header (type=0)
//!   byte  4      : flags — bit 0 INCLUDE_PCI_ALL (this IOMMU
//!                          owns every PCI device in the segment
//!                          NOT explicitly listed under another
//!                          DRHD), bit 1 ATS_REQUIRED.
//!   byte  5      : reserved
//!   bytes 6..7   : PCI segment number (LE16)
//!   bytes 8..15  : register base address (LE64) — the IOMMU MMIO base
//!   bytes 16..   : Device Scope structures (variable; decoded below)
//!
//! RMRR (Reserved Memory Region Reporting):
//!   bytes 0..3   : common header (type=1)
//!   bytes 4..5   : reserved
//!   bytes 6..7   : PCI segment number (LE16)
//!   bytes 8..15  : base address (LE64) — start of reserved region
//!   bytes 16..23 : limit address (LE64) — end of reserved region
//!                  (inclusive — VT-d spec §8.4 is explicit)
//!   bytes 24..   : Device Scope structures (variable; decoded below)
//!
//! Device Scope (VT-d spec §8.3.1), packed back to back after the fixed part:
//!   byte  0      : type — 1 PCI endpoint, 2 PCI sub-hierarchy, 3 IOAPIC,
//!                  4 MSI-capable HPET, 5 ACPI namespace device.
//!   byte  1      : length (6 + 2 * path entries).
//!   bytes 2..3   : flags / reserved.
//!   byte  4      : enumeration id (IOAPIC id, HPET number, ACPI device no).
//!   byte  5      : start bus number.
//!   bytes 6..    : path — (device, function) byte pairs, one per hop from
//!                  the start bus down to the device.
//!
//! Up to DMAR_MAX_SCOPES scopes are kept per DRHD / RMRR, each with up to
//! DMAR_MAX_SCOPE_PATH hops. Anything the fixed arrays cannot hold, and any
//! malformed scope (length < 6, odd path bytes, running past the entry),
//! stops scope decoding for that entry and sets `scope_incomplete`: the
//! consumer must then not narrow the entry to the scopes it did get (an
//! RMRR falls back to segment-wide). A malformed scope never stops the walk
//! of the remapping structures themselves.
//!
//! Sentinels emitted on parse failure:
//!   - `parse_dmar` returns `ok=false` (an out-of-band failure
//!     signal — distinct from a successfully parsed but empty
//!     table). The caller must check this BEFORE consuming any
//!     of the returned fields.
//!   - Per-entry overflow inside the structure loop terminates
//!     the loop and returns `ok=true` with whatever entries were
//!     decoded up to that point — partial data is better than
//!     none, and a malformed late entry shouldn't poison the
//!     parsed prefix.

#![no_std]

#[cfg(test)]
extern crate alloc;

use core::ptr;
use core::slice;

pub const DMAR_TYPE_DRHD: u16 = 0;
pub const DMAR_TYPE_RMRR: u16 = 1;
pub const DMAR_TYPE_ATSR: u16 = 2;
pub const DMAR_TYPE_RHSA: u16 = 3;
pub const DMAR_TYPE_ANDD: u16 = 4;
pub const DMAR_TYPE_SATC: u16 = 5;

pub const DMAR_DRHD_FLAG_INCLUDE_PCI_ALL: u8 = 1 << 0;
pub const DMAR_DRHD_FLAG_ATS_REQUIRED: u8 = 1 << 1;

pub const DMAR_HEADER_FLAG_INTR_REMAP: u8 = 1 << 0;
pub const DMAR_HEADER_FLAG_X2APIC_OPT_OUT: u8 = 1 << 1;
pub const DMAR_HEADER_FLAG_DMA_CTRL_PLATFORM_OPT_IN: u8 = 1 << 2;

pub const DMAR_MAX_DRHDS: usize = 32;
pub const DMAR_MAX_RMRRS: usize = 32;
pub const DMAR_MAX_SCOPES: usize = 8;
pub const DMAR_MAX_SCOPE_PATH: usize = 4;

pub const DMAR_SCOPE_PCI_ENDPOINT: u8 = 1;
pub const DMAR_SCOPE_PCI_SUBHIERARCHY: u8 = 2;
pub const DMAR_SCOPE_IOAPIC: u8 = 3;
pub const DMAR_SCOPE_HPET: u8 = 4;
pub const DMAR_SCOPE_ACPI_NAMESPACE: u8 = 5;

const DMAR_SDT_HEADER_BYTES: usize = 36;
const DMAR_HEADER_AFTER_SDT_BYTES: usize = 12; // HAW + flags + reserved
const DMAR_REMAP_COMMON_HEADER_BYTES: usize = 4;
const DMAR_DRHD_FIXED_BYTES: usize = 16;
const DMAR_RMRR_FIXED_BYTES: usize = 24;
const DMAR_SCOPE_FIXED_BYTES: usize = 6;

/// One decoded device scope. `path` holds `path_len` (device, function)
/// pairs as `path[2*i]`, `path[2*i + 1]`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DuetosDmarScope {
    pub scope_type: u8,
    pub enumeration_id: u8,
    pub start_bus: u8,
    pub path_len: u8,
    pub path: [u8; 2 * DMAR_MAX_SCOPE_PATH],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DuetosDmarDrhd {
    pub flags: u8,
    pub _pad0: u8,
    pub segment: u16,
    pub _pad1: u32,
    pub register_base: u64,
    pub n_scopes: u8,
    pub scope_incomplete: u8,
    pub _pad2: [u8; 6],
    pub scopes: [DuetosDmarScope; DMAR_MAX_SCOPES],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DuetosDmarRmrr {
    pub segment: u16,
    pub _pad: [u8; 6],
    pub base_address: u64,
    pub limit_address: u64,
    pub n_scopes: u8,
    pub scope_incomplete: u8,
    pub _pad2: [u8; 6],
    pub scopes: [DuetosDmarScope; DMAR_MAX_SCOPES],
}

#[repr(C)]
pub struct DuetosDmar {
    pub host_address_width: u8,
    pub flags: u8,
    pub _pad0: [u8; 2],
    pub n_drhds: u32,
    pub n_rmrrs: u32,
    pub drhds: [DuetosDmarDrhd; DMAR_MAX_DRHDS],
    pub rmrrs: [DuetosDmarRmrr; DMAR_MAX_RMRRS],
    pub ok: u8,
    pub _pad1: [u8; 7],
}

impl Default for DuetosDmar {
    fn default() -> Self {
        Self {
            host_address_width: 0,
            flags: 0,
            _pad0: [0; 2],
            n_drhds: 0,
            n_rmrrs: 0,
            drhds: [DuetosDmarDrhd::default(); DMAR_MAX_DRHDS],
            rmrrs: [DuetosDmarRmrr::default(); DMAR_MAX_RMRRS],
            ok: 0,
            _pad1: [0; 7],
        }
    }
}

#[inline]
fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    (buf[off] as u16) | ((buf[off + 1] as u16) << 8)
}

#[inline]
fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    let mut v: u64 = 0;
    for i in 0..8 {
        v |= (buf[off + i] as u64) << (i * 8);
    }
    v
}

/// Decode the device scopes in `buf[start..end)` into `scopes`. Returns
/// (count, incomplete). Bounded by `end` and by the fixed arrays; every
/// iteration consumes at least DMAR_SCOPE_FIXED_BYTES, so it terminates.
fn parse_scopes(buf: &[u8], start: usize, end: usize, scopes: &mut [DuetosDmarScope; DMAR_MAX_SCOPES]) -> (u8, bool) {
    let mut off = start;
    let mut n = 0usize;
    while off < end {
        if off + DMAR_SCOPE_FIXED_BYTES > end {
            return (n as u8, true);
        }
        let slen = buf[off + 1] as usize;
        if slen < DMAR_SCOPE_FIXED_BYTES || off + slen > end || !(slen - DMAR_SCOPE_FIXED_BYTES).is_multiple_of(2) {
            return (n as u8, true);
        }
        let hops = (slen - DMAR_SCOPE_FIXED_BYTES) / 2;
        if n >= DMAR_MAX_SCOPES || hops == 0 || hops > DMAR_MAX_SCOPE_PATH {
            return (n as u8, true);
        }
        let sc = &mut scopes[n];
        sc.scope_type = buf[off];
        sc.enumeration_id = buf[off + 4];
        sc.start_bus = buf[off + 5];
        sc.path_len = hops as u8;
        for h in 0..hops {
            sc.path[2 * h] = buf[off + DMAR_SCOPE_FIXED_BYTES + 2 * h];
            sc.path[2 * h + 1] = buf[off + DMAR_SCOPE_FIXED_BYTES + 2 * h + 1];
        }
        n += 1;
        off += slen;
    }
    (n as u8, false)
}

/// Parse a DMAR table. Fail closed: any malformed or incomplete table (bad
/// structure length, truncated tail, a known structure shorter than its fixed
/// part, more DRHD/RMRR than the fixed arrays hold, a walk that hits the
/// iteration cap) returns `false` with `out` zeroed (`ok == 0`), so no
/// half-parsed set of remapping units or reserved regions is ever used.
pub fn parse_dmar(buf: &[u8], out: &mut DuetosDmar) -> bool {
    let ok = parse_dmar_walk(buf, out);
    if !ok {
        *out = DuetosDmar::default();
    }
    ok
}

fn parse_dmar_walk(buf: &[u8], out: &mut DuetosDmar) -> bool {
    *out = DuetosDmar::default();
    if buf.len() < DMAR_SDT_HEADER_BYTES + DMAR_HEADER_AFTER_SDT_BYTES {
        return false;
    }
    if &buf[0..4] != b"DMAR" {
        return false;
    }

    // ACPI table `length` field at offset 4 must agree with the
    // buffer length the caller handed us. A firmware that lies
    // about its own table length is producing attacker-controlled
    // bounds; refuse rather than walk past the buffer end.
    let table_len = (buf[4] as u32) | ((buf[5] as u32) << 8) | ((buf[6] as u32) << 16) | ((buf[7] as u32) << 24);
    let min_len = DMAR_SDT_HEADER_BYTES + DMAR_HEADER_AFTER_SDT_BYTES;
    if (table_len as usize) > buf.len() || (table_len as usize) < min_len {
        return false;
    }
    let walk_end = table_len as usize;

    out.host_address_width = buf[DMAR_SDT_HEADER_BYTES];
    out.flags = buf[DMAR_SDT_HEADER_BYTES + 1];

    let mut off = DMAR_SDT_HEADER_BYTES + DMAR_HEADER_AFTER_SDT_BYTES;

    // Each iteration consumes one remapping structure. Bounded by
    // the table length and a hard iteration cap so a circular /
    // malformed length field cannot spin the loop forever. The walk
    // must end exactly at the table end: a bad length, a stray tail
    // shorter than a structure header, a known structure shorter than
    // its fixed part, a DRHD/RMRR beyond the fixed arrays, or running
    // out of iterations all mean a remapping unit or reserved region
    // may have been dropped, so the whole table is refused.
    let mut iter_cap = 256usize;
    while off < walk_end {
        if iter_cap == 0 || off + DMAR_REMAP_COMMON_HEADER_BYTES > walk_end {
            return false;
        }
        iter_cap -= 1;

        let ty = read_u16_le(buf, off);
        let len = read_u16_le(buf, off + 2) as usize;
        // Length must be at least the common header and must not
        // walk us past the end of the table. A zero-length entry
        // would also infinitely loop - refuse it.
        if len < DMAR_REMAP_COMMON_HEADER_BYTES || off + len > walk_end {
            return false;
        }

        match ty {
            DMAR_TYPE_DRHD => {
                if len < DMAR_DRHD_FIXED_BYTES || (out.n_drhds as usize) >= DMAR_MAX_DRHDS {
                    return false;
                }
                let i = out.n_drhds as usize;
                out.drhds[i].flags = buf[off + 4];
                out.drhds[i].segment = read_u16_le(buf, off + 6);
                out.drhds[i].register_base = read_u64_le(buf, off + 8);
                let (n, incomplete) =
                    parse_scopes(buf, off + DMAR_DRHD_FIXED_BYTES, off + len, &mut out.drhds[i].scopes);
                out.drhds[i].n_scopes = n;
                out.drhds[i].scope_incomplete = incomplete as u8;
                out.n_drhds += 1;
            }
            DMAR_TYPE_RMRR => {
                if len < DMAR_RMRR_FIXED_BYTES || (out.n_rmrrs as usize) >= DMAR_MAX_RMRRS {
                    return false;
                }
                let i = out.n_rmrrs as usize;
                out.rmrrs[i].segment = read_u16_le(buf, off + 6);
                out.rmrrs[i].base_address = read_u64_le(buf, off + 8);
                out.rmrrs[i].limit_address = read_u64_le(buf, off + 16);
                let (n, incomplete) =
                    parse_scopes(buf, off + DMAR_RMRR_FIXED_BYTES, off + len, &mut out.rmrrs[i].scopes);
                out.rmrrs[i].n_scopes = n;
                out.rmrrs[i].scope_incomplete = incomplete as u8;
                out.n_rmrrs += 1;
            }
            // ATSR, RHSA, ANDD, SATC: recognised but not parsed
            // by v0. Forward-compat — Intel may add more types in
            // a future spec rev; an unknown type is skipped, not
            // rejected.
            _ => {}
        }

        off += len;
    }

    out.ok = 1;
    true
}

/// # Safety
///
/// `buf` must point to at least `len` readable bytes of an ACPI
/// table image. `out` must point to a writable `DuetosDmar`.
#[no_mangle]
pub unsafe extern "C" fn duetos_dmar_parse(buf: *const u8, len: usize, out: *mut DuetosDmar) -> bool {
    if buf.is_null() || out.is_null() || len == 0 {
        return false;
    }
    // SAFETY: the function precondition guarantees `buf` is valid
    // for `len` readable bytes, and `out` is a writable
    // DuetosDmar. The two regions don't overlap (caller passes a
    // distinct out struct).
    let slice_ref = unsafe { slice::from_raw_parts(buf, len) };
    let out_ref = unsafe { &mut *out };
    parse_dmar(slice_ref, out_ref)
}

/// # Safety
///
/// `out` must point to a writable `DuetosDmar`.
#[no_mangle]
pub unsafe extern "C" fn duetos_dmar_zero(out: *mut DuetosDmar) {
    if out.is_null() {
        return;
    }
    // SAFETY: caller-supplied `out` is a writable DuetosDmar (see
    // function precondition). DuetosDmar has no drop glue (all
    // fields are POD), so overwriting via `ptr::write` is safe.
    unsafe { ptr::write(out, DuetosDmar::default()) };
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    fn make_header(table_len: u32) -> Vec<u8> {
        let mut h = vec![0u8; DMAR_SDT_HEADER_BYTES + DMAR_HEADER_AFTER_SDT_BYTES];
        h[0..4].copy_from_slice(b"DMAR");
        h[4..8].copy_from_slice(&table_len.to_le_bytes());
        h[DMAR_SDT_HEADER_BYTES] = 39; // HAW
        h[DMAR_SDT_HEADER_BYTES + 1] = DMAR_HEADER_FLAG_INTR_REMAP;
        h
    }

    fn push_drhd(buf: &mut Vec<u8>, flags: u8, segment: u16, base: u64) {
        let start = buf.len();
        buf.resize(start + DMAR_DRHD_FIXED_BYTES, 0);
        buf[start..start + 2].copy_from_slice(&DMAR_TYPE_DRHD.to_le_bytes());
        buf[start + 2..start + 4].copy_from_slice(&(DMAR_DRHD_FIXED_BYTES as u16).to_le_bytes());
        buf[start + 4] = flags;
        buf[start + 6..start + 8].copy_from_slice(&segment.to_le_bytes());
        buf[start + 8..start + 16].copy_from_slice(&base.to_le_bytes());
    }

    fn push_rmrr(buf: &mut Vec<u8>, segment: u16, base: u64, limit: u64) {
        let start = buf.len();
        buf.resize(start + DMAR_RMRR_FIXED_BYTES, 0);
        buf[start..start + 2].copy_from_slice(&DMAR_TYPE_RMRR.to_le_bytes());
        buf[start + 2..start + 4].copy_from_slice(&(DMAR_RMRR_FIXED_BYTES as u16).to_le_bytes());
        buf[start + 6..start + 8].copy_from_slice(&segment.to_le_bytes());
        buf[start + 8..start + 16].copy_from_slice(&base.to_le_bytes());
        buf[start + 16..start + 24].copy_from_slice(&limit.to_le_bytes());
    }

    #[test]
    fn empty_dmar_parses_no_entries() {
        let mut buf = make_header(0);
        let total = buf.len() as u32;
        buf[4..8].copy_from_slice(&total.to_le_bytes());
        let mut out = DuetosDmar::default();
        assert!(parse_dmar(&buf, &mut out));
        assert_eq!(out.host_address_width, 39);
        assert_eq!(out.flags, DMAR_HEADER_FLAG_INTR_REMAP);
        assert_eq!(out.n_drhds, 0);
        assert_eq!(out.n_rmrrs, 0);
    }

    #[test]
    fn single_drhd_captured() {
        let mut buf = make_header(0);
        push_drhd(&mut buf, DMAR_DRHD_FLAG_INCLUDE_PCI_ALL, 0, 0xFED90000);
        let total = buf.len() as u32;
        buf[4..8].copy_from_slice(&total.to_le_bytes());
        let mut out = DuetosDmar::default();
        assert!(parse_dmar(&buf, &mut out));
        assert_eq!(out.n_drhds, 1);
        assert_eq!(out.drhds[0].flags, DMAR_DRHD_FLAG_INCLUDE_PCI_ALL);
        assert_eq!(out.drhds[0].segment, 0);
        assert_eq!(out.drhds[0].register_base, 0xFED90000);
    }

    #[test]
    fn drhd_and_rmrr_in_order() {
        let mut buf = make_header(0);
        push_drhd(&mut buf, 0, 0, 0xFED90000);
        push_rmrr(&mut buf, 0, 0x000A0000, 0x000BFFFF);
        push_drhd(&mut buf, DMAR_DRHD_FLAG_INCLUDE_PCI_ALL, 0, 0xFED91000);
        let total = buf.len() as u32;
        buf[4..8].copy_from_slice(&total.to_le_bytes());
        let mut out = DuetosDmar::default();
        assert!(parse_dmar(&buf, &mut out));
        assert_eq!(out.n_drhds, 2);
        assert_eq!(out.drhds[1].flags, DMAR_DRHD_FLAG_INCLUDE_PCI_ALL);
        assert_eq!(out.drhds[1].register_base, 0xFED91000);
        assert_eq!(out.n_rmrrs, 1);
        assert_eq!(out.rmrrs[0].base_address, 0x000A0000);
        assert_eq!(out.rmrrs[0].limit_address, 0x000BFFFF);
    }

    #[test]
    fn bad_signature_rejected() {
        let mut buf = make_header(0);
        buf[0] = b'X';
        let total = buf.len() as u32;
        buf[4..8].copy_from_slice(&total.to_le_bytes());
        let mut out = DuetosDmar::default();
        assert!(!parse_dmar(&buf, &mut out));
    }

    #[test]
    fn truncated_table_length_rejected() {
        let mut buf = make_header(0);
        push_drhd(&mut buf, 0, 0, 0xFED90000);
        // Claim a table length larger than the actual buffer.
        let lying_len = (buf.len() + 64) as u32;
        buf[4..8].copy_from_slice(&lying_len.to_le_bytes());
        let mut out = DuetosDmar::default();
        assert!(!parse_dmar(&buf, &mut out));
    }

    #[test]
    fn zero_length_entry_rejected() {
        let mut buf = make_header(0);
        // Hand-craft a zero-length remapping structure.
        let start = buf.len();
        buf.resize(start + 8, 0);
        buf[start..start + 2].copy_from_slice(&DMAR_TYPE_DRHD.to_le_bytes());
        // length = 0
        let total = buf.len() as u32;
        buf[4..8].copy_from_slice(&total.to_le_bytes());
        let mut out = DuetosDmar::default();
        assert!(!parse_dmar(&buf, &mut out));
        assert_eq!((out.n_drhds, out.ok), (0, 0));
    }

    #[test]
    fn unknown_type_skipped_not_rejected() {
        let mut buf = make_header(0);
        let start = buf.len();
        buf.resize(start + 8, 0);
        buf[start..start + 2].copy_from_slice(&99u16.to_le_bytes()); // unknown type
        buf[start + 2..start + 4].copy_from_slice(&8u16.to_le_bytes()); // 8 bytes total
                                                                        // Now follow with a real DRHD.
        push_drhd(&mut buf, 0, 0, 0xFED90000);
        let total = buf.len() as u32;
        buf[4..8].copy_from_slice(&total.to_le_bytes());
        let mut out = DuetosDmar::default();
        assert!(parse_dmar(&buf, &mut out));
        assert_eq!(out.n_drhds, 1);
        assert_eq!(out.drhds[0].register_base, 0xFED90000);
    }

    #[test]
    fn drhd_overflow_rejected() {
        let mut buf = make_header(0);
        for i in 0..(DMAR_MAX_DRHDS + 4) {
            push_drhd(&mut buf, 0, 0, 0xFED90000 + (i as u64) * 0x1000);
        }
        let total = buf.len() as u32;
        buf[4..8].copy_from_slice(&total.to_le_bytes());
        let mut out = DuetosDmar::default();
        assert!(!parse_dmar(&buf, &mut out));
        assert_eq!((out.n_drhds, out.ok), (0, 0));
    }

    #[test]
    fn null_inputs_rejected() {
        let mut out = DuetosDmar::default();
        unsafe {
            assert!(!duetos_dmar_parse(core::ptr::null(), 64, &mut out));
            assert!(!duetos_dmar_parse(b"DMAR".as_ptr(), 0, &mut out));
            assert!(!duetos_dmar_parse(b"DMAR".as_ptr(), 64, core::ptr::null_mut()));
        }
    }
    fn scope_bytes(ty: u8, enum_id: u8, start_bus: u8, path: &[(u8, u8)]) -> Vec<u8> {
        let mut v = vec![
            ty,
            (DMAR_SCOPE_FIXED_BYTES + 2 * path.len()) as u8,
            0,
            0,
            enum_id,
            start_bus,
        ];
        for &(d, f) in path {
            v.push(d);
            v.push(f);
        }
        v
    }

    fn push_entry_with_scopes(buf: &mut Vec<u8>, ty: u16, fixed: usize, scopes: &[u8], fill: impl Fn(&mut [u8])) {
        let start = buf.len();
        let len = fixed + scopes.len();
        buf.resize(start + fixed, 0);
        buf[start..start + 2].copy_from_slice(&ty.to_le_bytes());
        buf[start + 2..start + 4].copy_from_slice(&(len as u16).to_le_bytes());
        fill(&mut buf[start..start + fixed]);
        buf.extend_from_slice(scopes);
    }

    fn finish(buf: &mut Vec<u8>) {
        let total = buf.len() as u32;
        buf[4..8].copy_from_slice(&total.to_le_bytes());
    }

    #[test]
    fn drhd_scopes_ioapic_hpet_endpoint_multi_hop() {
        let mut buf = make_header(0);
        let mut sc = scope_bytes(DMAR_SCOPE_IOAPIC, 2, 0xF0, &[(0x1F, 0)]);
        sc.extend(scope_bytes(DMAR_SCOPE_HPET, 0, 0x00, &[(0x1F, 7)]));
        sc.extend(scope_bytes(
            DMAR_SCOPE_PCI_ENDPOINT,
            0,
            0x00,
            &[(0x1C, 0), (0x00, 0), (0x02, 3)],
        ));
        push_entry_with_scopes(&mut buf, DMAR_TYPE_DRHD, DMAR_DRHD_FIXED_BYTES, &sc, |e| {
            e[4] = DMAR_DRHD_FLAG_INCLUDE_PCI_ALL;
            e[8..16].copy_from_slice(&0xFED9_0000u64.to_le_bytes());
        });
        finish(&mut buf);
        let mut out = DuetosDmar::default();
        assert!(parse_dmar(&buf, &mut out));
        let d = &out.drhds[0];
        assert_eq!(d.flags, DMAR_DRHD_FLAG_INCLUDE_PCI_ALL);
        assert_eq!(d.n_scopes, 3);
        assert_eq!(d.scope_incomplete, 0);
        assert_eq!(d.scopes[0].scope_type, DMAR_SCOPE_IOAPIC);
        assert_eq!(d.scopes[0].enumeration_id, 2);
        assert_eq!(d.scopes[0].start_bus, 0xF0);
        assert_eq!(
            (d.scopes[0].path_len, d.scopes[0].path[0], d.scopes[0].path[1]),
            (1, 0x1F, 0)
        );
        assert_eq!(d.scopes[1].scope_type, DMAR_SCOPE_HPET);
        assert_eq!(d.scopes[1].path[1], 7);
        assert_eq!(d.scopes[2].path_len, 3);
        assert_eq!(&d.scopes[2].path[0..6], &[0x1C, 0, 0, 0, 0x02, 3]);
    }

    #[test]
    fn rmrr_scopes_captured() {
        let mut buf = make_header(0);
        let mut sc = scope_bytes(DMAR_SCOPE_PCI_ENDPOINT, 0, 0, &[(0x14, 0)]);
        sc.extend(scope_bytes(DMAR_SCOPE_PCI_ENDPOINT, 0, 0, &[(0x02, 0)]));
        push_entry_with_scopes(&mut buf, DMAR_TYPE_RMRR, DMAR_RMRR_FIXED_BYTES, &sc, |e| {
            e[8..16].copy_from_slice(&0x7A00_0000u64.to_le_bytes());
            e[16..24].copy_from_slice(&0x7A7F_FFFFu64.to_le_bytes());
        });
        finish(&mut buf);
        let mut out = DuetosDmar::default();
        assert!(parse_dmar(&buf, &mut out));
        let r = &out.rmrrs[0];
        assert_eq!(r.base_address, 0x7A00_0000);
        assert_eq!(r.n_scopes, 2);
        assert_eq!(r.scope_incomplete, 0);
        assert_eq!((r.scopes[0].path[0], r.scopes[1].path[0]), (0x14, 0x02));
    }

    #[test]
    fn zero_length_scope_stops_scopes_not_the_walk() {
        let mut buf = make_header(0);
        let mut sc = scope_bytes(DMAR_SCOPE_PCI_ENDPOINT, 0, 0, &[(0x14, 0)]);
        sc.extend([DMAR_SCOPE_PCI_ENDPOINT, 0, 0, 0, 0, 0]); // length 0
        push_entry_with_scopes(&mut buf, DMAR_TYPE_RMRR, DMAR_RMRR_FIXED_BYTES, &sc, |_| {});
        push_drhd(&mut buf, 0, 0, 0xFED9_1000);
        finish(&mut buf);
        let mut out = DuetosDmar::default();
        assert!(parse_dmar(&buf, &mut out));
        assert_eq!(out.rmrrs[0].n_scopes, 1);
        assert_eq!(out.rmrrs[0].scope_incomplete, 1);
        assert_eq!(out.n_drhds, 1); // the next structure still decodes
        assert_eq!(out.drhds[0].register_base, 0xFED9_1000);
        assert_eq!(out.drhds[0].n_scopes, 0);
        assert_eq!(out.drhds[0].scope_incomplete, 0);
    }

    #[test]
    fn truncated_and_odd_scopes_marked_incomplete() {
        // Scope claims 8 bytes but only 7 remain in the entry.
        let mut buf = make_header(0);
        let sc = [DMAR_SCOPE_PCI_ENDPOINT, 8, 0, 0, 0, 0, 0x14];
        push_entry_with_scopes(&mut buf, DMAR_TYPE_DRHD, DMAR_DRHD_FIXED_BYTES, &sc, |_| {});
        finish(&mut buf);
        let mut out = DuetosDmar::default();
        assert!(parse_dmar(&buf, &mut out));
        assert_eq!(out.drhds[0].n_scopes, 0);
        assert_eq!(out.drhds[0].scope_incomplete, 1);

        // Odd path byte count (length 7) and a 3-byte tail shorter than a scope header.
        let mut buf = make_header(0);
        let sc = [DMAR_SCOPE_PCI_ENDPOINT, 7, 0, 0, 0, 0, 0x14];
        push_entry_with_scopes(&mut buf, DMAR_TYPE_DRHD, DMAR_DRHD_FIXED_BYTES, &sc, |_| {});
        let tail = [DMAR_SCOPE_IOAPIC, 8, 0];
        push_entry_with_scopes(&mut buf, DMAR_TYPE_DRHD, DMAR_DRHD_FIXED_BYTES, &tail, |_| {});
        finish(&mut buf);
        let mut out = DuetosDmar::default();
        assert!(parse_dmar(&buf, &mut out));
        assert_eq!(out.n_drhds, 2);
        assert_eq!((out.drhds[0].n_scopes, out.drhds[0].scope_incomplete), (0, 1));
        assert_eq!((out.drhds[1].n_scopes, out.drhds[1].scope_incomplete), (0, 1));
    }

    #[test]
    fn scope_overflow_and_long_path_marked_incomplete() {
        let mut buf = make_header(0);
        let mut sc = Vec::new();
        for i in 0..(DMAR_MAX_SCOPES + 1) {
            sc.extend(scope_bytes(DMAR_SCOPE_PCI_ENDPOINT, 0, 0, &[(i as u8, 0)]));
        }
        push_entry_with_scopes(&mut buf, DMAR_TYPE_RMRR, DMAR_RMRR_FIXED_BYTES, &sc, |_| {});
        let long = scope_bytes(DMAR_SCOPE_PCI_ENDPOINT, 0, 0, &[(1, 0), (0, 0), (0, 0), (0, 0), (2, 0)]);
        push_entry_with_scopes(&mut buf, DMAR_TYPE_RMRR, DMAR_RMRR_FIXED_BYTES, &long, |_| {});
        finish(&mut buf);
        let mut out = DuetosDmar::default();
        assert!(parse_dmar(&buf, &mut out));
        assert_eq!(out.rmrrs[0].n_scopes as usize, DMAR_MAX_SCOPES);
        assert_eq!(out.rmrrs[0].scope_incomplete, 1);
        assert_eq!((out.rmrrs[1].n_scopes, out.rmrrs[1].scope_incomplete), (0, 1));
    }

    fn assert_rejected(buf: &[u8]) {
        let mut out = DuetosDmar::default();
        assert!(!parse_dmar(buf, &mut out));
        // Fail closed: nothing from the refused table may be usable.
        assert_eq!(out.ok, 0);
        assert_eq!(out.n_drhds, 0);
        assert_eq!(out.n_rmrrs, 0);
    }

    #[test]
    fn bad_remap_length_rejected_not_truncated_ok() {
        // A valid DRHD followed by a structure whose length runs past the table.
        let mut buf = make_header(0);
        push_drhd(&mut buf, 0, 0, 0xFED9_0000);
        let start = buf.len();
        buf.resize(start + 8, 0);
        buf[start..start + 2].copy_from_slice(&DMAR_TYPE_RMRR.to_le_bytes());
        buf[start + 2..start + 4].copy_from_slice(&200u16.to_le_bytes());
        finish(&mut buf);
        assert_rejected(&buf);
    }

    #[test]
    fn short_known_structure_rejected() {
        // DRHD claiming a length below its fixed part, RMRR likewise.
        for ty in [DMAR_TYPE_DRHD, DMAR_TYPE_RMRR] {
            let mut buf = make_header(0);
            let start = buf.len();
            buf.resize(start + 8, 0);
            buf[start..start + 2].copy_from_slice(&ty.to_le_bytes());
            buf[start + 2..start + 4].copy_from_slice(&8u16.to_le_bytes());
            finish(&mut buf);
            assert_rejected(&buf);
        }
    }

    #[test]
    fn trailing_partial_header_rejected() {
        let mut buf = make_header(0);
        push_drhd(&mut buf, 0, 0, 0xFED9_0000);
        buf.extend_from_slice(&[0x01, 0x00]); // 2 stray bytes, less than a structure header
        finish(&mut buf);
        assert_rejected(&buf);
    }

    #[test]
    fn table_length_below_header_rejected() {
        let mut buf = make_header(0);
        buf[4..8].copy_from_slice(&8u32.to_le_bytes());
        assert_rejected(&buf);
    }

    #[test]
    fn drhd_and_rmrr_capacity_overflow_rejected() {
        let mut buf = make_header(0);
        for i in 0..(DMAR_MAX_DRHDS as u64 + 1) {
            push_drhd(&mut buf, 0, 0, 0xFED9_0000 + i * 0x1000);
        }
        finish(&mut buf);
        assert_rejected(&buf);

        let mut buf = make_header(0);
        for i in 0..(DMAR_MAX_RMRRS as u64 + 1) {
            push_rmrr(&mut buf, 0, 0x7A00_0000 + i * 0x1_0000, 0x7A00_FFFF + i * 0x1_0000);
        }
        finish(&mut buf);
        assert_rejected(&buf);
    }

    #[test]
    fn exactly_max_entries_accepted() {
        let mut buf = make_header(0);
        for i in 0..DMAR_MAX_DRHDS as u64 {
            push_drhd(&mut buf, 0, 0, 0xFED9_0000 + i * 0x1000);
        }
        for i in 0..DMAR_MAX_RMRRS as u64 {
            push_rmrr(&mut buf, 0, 0x7A00_0000 + i * 0x1_0000, 0x7A00_FFFF + i * 0x1_0000);
        }
        finish(&mut buf);
        let mut out = DuetosDmar::default();
        assert!(parse_dmar(&buf, &mut out));
        assert_eq!(out.ok, 1);
        assert_eq!(out.n_drhds as usize, DMAR_MAX_DRHDS);
        assert_eq!(out.n_rmrrs as usize, DMAR_MAX_RMRRS);
    }

    #[test]
    fn structure_count_beyond_walk_cap_rejected() {
        // 300 skippable unknown structures exceed the 256-iteration walk cap:
        // the tail was never examined, so the table must not read as complete.
        let mut buf = make_header(0);
        for _ in 0..300 {
            let start = buf.len();
            buf.resize(start + 8, 0);
            buf[start..start + 2].copy_from_slice(&99u16.to_le_bytes());
            buf[start + 2..start + 4].copy_from_slice(&8u16.to_le_bytes());
        }
        finish(&mut buf);
        assert_rejected(&buf);
    }
    #[test]
    fn ffi_layout_sizes() {
        assert_eq!(core::mem::size_of::<DuetosDmarScope>(), 12);
        assert_eq!(core::mem::size_of::<DuetosDmarDrhd>(), 120);
        assert_eq!(core::mem::size_of::<DuetosDmarRmrr>(), 128);
    }
}
