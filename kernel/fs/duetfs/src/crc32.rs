// CRC32 (IEEE 802.3 / zlib polynomial 0xEDB88320), no_std.
//
// Used by the v2 superblock to detect corruption between mounts —
// a clean shutdown writes a CRC over the SB; a torn write at boot
// detects as Invalid and fsck rebuilds. The polynomial / table
// match `kernel/util/crc32.h` so a host-side dump tool can verify
// images cross-language.
//
// Slicing-by-8: eight bytes per step through eight tables. TABLES[0] is the
// usual byte table; TABLES[k][b] is the CRC of byte `b` followed by k zero
// bytes, so the eight lookups of one step simply XOR together. Every block
// read or written is checksummed, which made the one-byte-at-a-time loop a
// large part of the cost of file I/O. The 8 KiB of tables live in .rodata
// (static const), so this module adds nothing to .bss.

const POLY: u32 = 0xEDB88320;

const fn build_tables() -> [[u32; 256]; 8] {
    let mut t = [[0u32; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut bit = 0;
        while bit < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ POLY } else { c >> 1 };
            bit += 1;
        }
        t[0][i] = c;
        i += 1;
    }
    let mut k = 1;
    while k < 8 {
        let mut i = 0;
        while i < 256 {
            let prev = t[k - 1][i];
            t[k][i] = (prev >> 8) ^ t[0][(prev & 0xFF) as usize];
            i += 1;
        }
        k += 1;
    }
    t
}

static TABLES: [[u32; 256]; 8] = build_tables();

/// Compute the CRC32 of `bytes`. Initial value 0xFFFFFFFF, final
/// XOR 0xFFFFFFFF (matches zlib / IEEE 802.3 / kernel/util/crc32).
pub fn crc32(bytes: &[u8]) -> u32 {
    let [t0, t1, t2, t3, t4, t5, t6, t7] = &TABLES;
    let mut c: u32 = 0xFFFFFFFF;
    let mut words = bytes.chunks_exact(8);
    for w in &mut words {
        let [a, b, d, e] = (c ^ u32::from_le_bytes([w[0], w[1], w[2], w[3]])).to_le_bytes();
        // The first byte still has seven bytes behind it, the last none.
        c = t7[a as usize]
            ^ t6[b as usize]
            ^ t5[d as usize]
            ^ t4[e as usize]
            ^ t3[w[4] as usize]
            ^ t2[w[5] as usize]
            ^ t1[w[6] as usize]
            ^ t0[w[7] as usize];
    }
    for &b in words.remainder() {
        c = (c >> 8) ^ t0[((c ^ b as u32) & 0xFF) as usize];
    }
    c ^ 0xFFFFFFFF
}
