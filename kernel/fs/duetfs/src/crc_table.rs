// Per-block CRC table.
//
// Stored in `crc_blocks` consecutive blocks starting at LBA
// CRC_TABLE_LBA, where `crc_blocks = ceil(total_blocks / 1024)`
// (1..=MAX_CRC_TABLE_BLOCKS). Layout: little-endian u32 entries,
// indexed by FS block LBA — entry `lba` lives in table block
// `lba / CRC_ENTRIES_PER_BLOCK`. Entry [SUPERBLOCK_LBA] mirrors the
// SB's own sb_crc32 (the SB has a self-contained CRC, duplicated here
// so a uniform fsck pass works).
//
// The in-memory copy lives on the heap (at most 32 × 4 KiB = 128 KiB,
// never on the kernel stack) and is allocated fallibly so an OOM
// surfaces as an error instead of a panic. A per-block dirty mask
// (one bit per table block, so <= 32 bits) lets `flush` and the
// journal path write back only the blocks that actually changed.
//
// Updates: every write through Fs::write_data_block recomputes
// the entry for the written LBA. Reads through Fs::read_data_block
// verify data-region blocks before returning bytes to callers; fsck
// still uses raw block reads so it can report and repair mismatches.
//
// The CRC table itself isn't covered by its own CRC entries (would
// be circular); fsck flags any non-zero entry for a CRC-table LBA as
// suspicious.

use alloc::vec::Vec;

use crate::block_dev::{BlockDevice, BlockResult};
use crate::crc32::crc32;
use crate::format::{BLOCK_SIZE, CRC_ENTRIES_PER_BLOCK, CRC_TABLE_LBA, MAX_CRC_TABLE_BLOCKS};

pub struct CrcTable {
    bytes: Vec<u8>,
    crc_blocks: u32,
    /// Bit `i` set = table block `i` differs from the on-disk copy.
    dirty_mask: u32,
}

/// Why a CRC table could not be materialised.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug))]
pub enum CrcTableError {
    /// `crc_blocks` outside 1..=MAX_CRC_TABLE_BLOCKS.
    Invalid,
    /// Heap allocation for the table failed.
    NoMemory,
    /// Block device read/write failed.
    Io,
}

fn mask_for(crc_blocks: u32) -> u32 {
    if crc_blocks >= u32::BITS {
        u32::MAX
    } else {
        (1u32 << crc_blocks) - 1
    }
}

fn alloc_zeroed(crc_blocks: u32) -> Result<Vec<u8>, CrcTableError> {
    if crc_blocks == 0 || crc_blocks > MAX_CRC_TABLE_BLOCKS {
        return Err(CrcTableError::Invalid);
    }
    let len = (crc_blocks as usize)
        .checked_mul(BLOCK_SIZE)
        .ok_or(CrcTableError::Invalid)?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len).map_err(|_| CrcTableError::NoMemory)?;
    // Within the reserved capacity: never reallocates.
    bytes.resize(len, 0);
    Ok(bytes)
}

impl CrcTable {
    /// Read `crc_blocks` table blocks starting at CRC_TABLE_LBA.
    pub fn load<D: BlockDevice + ?Sized>(dev: &D, crc_blocks: u32) -> Result<Self, CrcTableError> {
        let mut bytes = alloc_zeroed(crc_blocks)?;
        for (i, chunk) in bytes.chunks_exact_mut(BLOCK_SIZE).enumerate() {
            dev.read_block(CRC_TABLE_LBA + i as u32, chunk)
                .map_err(|_| CrcTableError::Io)?;
        }
        Ok(Self {
            bytes,
            crc_blocks,
            dirty_mask: 0,
        })
    }

    /// All-zero table of `crc_blocks` blocks, every block dirty.
    pub fn fresh(crc_blocks: u32) -> Result<Self, CrcTableError> {
        let bytes = alloc_zeroed(crc_blocks)?;
        Ok(Self {
            bytes,
            crc_blocks,
            dirty_mask: mask_for(crc_blocks),
        })
    }

    #[allow(dead_code)] // layout introspection for fsck / tests
    pub fn crc_blocks(&self) -> u32 {
        self.crc_blocks
    }

    /// Number of LBAs this table covers.
    pub fn entries(&self) -> u32 {
        self.crc_blocks * CRC_ENTRIES_PER_BLOCK
    }

    pub fn get(&self, lba: u32) -> Option<u32> {
        if lba >= self.entries() {
            return None;
        }
        let off = (lba as usize) * 4;
        Some(u32::from_le_bytes([
            self.bytes[off],
            self.bytes[off + 1],
            self.bytes[off + 2],
            self.bytes[off + 3],
        ]))
    }

    /// Set the CRC entry for `lba` to `crc`. No-op if `lba` is
    /// out of range — caller's responsibility to bound.
    pub fn set(&mut self, lba: u32, crc: u32) {
        if lba >= self.entries() {
            return;
        }
        let off = (lba as usize) * 4;
        let bytes = crc.to_le_bytes();
        if self.bytes[off..off + 4] == bytes {
            return;
        }
        self.bytes[off..off + 4].copy_from_slice(&bytes);
        self.dirty_mask |= 1u32 << (lba / CRC_ENTRIES_PER_BLOCK);
    }

    /// Compute the CRC for the contents of a block.
    #[allow(dead_code)] // exposed for callers that want to peek without writing
    pub fn compute(block: &[u8]) -> u32 {
        crc32(block)
    }

    #[allow(dead_code)] // journal-path introspection + tests
    pub fn dirty_count(&self) -> u32 {
        self.dirty_mask.count_ones()
    }

    /// Write every dirty table block (and only those) to the device.
    pub fn flush<D: BlockDevice + ?Sized>(&mut self, dev: &mut D) -> BlockResult<()> {
        let mut mask = self.dirty_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros();
            let off = (idx as usize) * BLOCK_SIZE;
            dev.write_block(CRC_TABLE_LBA + idx, &self.bytes[off..off + BLOCK_SIZE])?;
            mask &= !(1u32 << idx);
            self.dirty_mask &= !(1u32 << idx);
        }
        Ok(())
    }

    /// Stage every dirty table block as a `(lba, bytes)` journal op in
    /// `out`, borrowing directly from the in-memory table (no copies,
    /// no stack blocks). Returns the number of ops written, or `None`
    /// — without touching `out`'s meaning — when more blocks are dirty
    /// than `out` can hold, so a caller can never silently drop a
    /// dirty CRC block or overrun MAX_JOURNAL_OPS. The dirty mask is
    /// left intact; call `mark_clean` once the journal commit lands.
    pub fn materialise_dirty<'a>(&'a self, out: &mut [(u32, &'a [u8])]) -> Option<usize> {
        if self.dirty_mask.count_ones() as usize > out.len() {
            return None;
        }
        let mut n = 0usize;
        let mut mask = self.dirty_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros();
            let off = (idx as usize) * BLOCK_SIZE;
            out[n] = (CRC_TABLE_LBA + idx, &self.bytes[off..off + BLOCK_SIZE]);
            n += 1;
            mask &= !(1u32 << idx);
        }
        Some(n)
    }

    /// Declare the in-memory table identical to the on-disk copy
    /// (after a journal transaction carrying every dirty block
    /// committed and applied).
    pub fn mark_clean(&mut self) {
        self.dirty_mask = 0;
    }

    /// Reload every CRC-table block from disk in place (zero allocation)
    /// and clear the dirty mask, used to restore in-memory state after a
    /// failed commit transaction.
    pub fn reload_from_disk<D: BlockDevice + ?Sized>(&mut self, dev: &D) -> BlockResult<()> {
        for (i, chunk) in self.bytes.chunks_exact_mut(BLOCK_SIZE).enumerate() {
            dev.read_block(CRC_TABLE_LBA + i as u32, chunk)?;
        }
        self.dirty_mask = 0;
        Ok(())
    }

    /// Raw bytes of table block `idx` (for snapshot / fsck tooling).
    #[allow(dead_code)]
    pub fn block_bytes(&self, idx: u32) -> Option<&[u8]> {
        if idx >= self.crc_blocks {
            return None;
        }
        let off = (idx as usize) * BLOCK_SIZE;
        Some(&self.bytes[off..off + BLOCK_SIZE])
    }
}
