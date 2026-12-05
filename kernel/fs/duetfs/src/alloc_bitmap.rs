// Free-block bitmap allocator.
//
// One bit per filesystem block, packed LSB-first within each byte.
// `bit set = block in use`. The bitmap lives at LBA 1 (BITMAP_LBA),
// occupying one block. Total addressable image size is therefore
// capped at BITMAP_BITS (32768 blocks = 128 MiB) in v1.
//
// The allocator caches the bitmap in RAM for the lifetime of an
// open `Fs` (see fs.rs) and writes it back through the block
// device on every mutation. v1 does not journal; a crash mid-
// operation will leave a node and a bitmap entry that disagree,
// which `fsck` will reconcile in a future slice.

use crate::block_dev::{BlockBuf, BlockDevice, BlockResult};
use crate::format::{BITMAP_BITS, BITMAP_LBA, BLOCK_SIZE, MAX_TOTAL_BLOCKS};

pub struct BitmapAllocator {
    bits: BlockBuf,
    total_blocks: u32,
    free_count: u32,
    dirty: bool,
}

impl BitmapAllocator {
    pub fn load<D: BlockDevice + ?Sized>(dev: &D, total_blocks: u32) -> BlockResult<Self> {
        let mut bits = BlockBuf::new_zeroed()?;
        dev.read_block(BITMAP_LBA, &mut *bits)?;
        let mut free_count: u32 = 0;
        for b in 0..total_blocks.min(MAX_TOTAL_BLOCKS) {
            if !bit_get(&bits, b) {
                free_count += 1;
            }
        }
        Ok(Self {
            bits,
            total_blocks,
            free_count,
            dirty: false,
        })
    }

    pub fn fresh(total_blocks: u32) -> BlockResult<Self> {
        let bits = BlockBuf::new_zeroed()?;
        let clamped = total_blocks.min(MAX_TOTAL_BLOCKS);
        Ok(Self {
            bits,
            total_blocks: clamped,
            free_count: clamped,
            dirty: true,
        })
    }

    pub fn free_count(&self) -> u32 {
        self.free_count
    }

    pub fn as_bytes(&self) -> &[u8; BLOCK_SIZE] {
        &self.bits
    }

    pub fn mark_clean(&mut self) {
        self.dirty = false;
    }

    pub fn is_pinned_bit(pinned: &[u8; BLOCK_SIZE], block: u32) -> bool {
        bit_get(pinned, block)
    }

    /// Count blocks in `0..self.total_blocks` that are free in the live
    /// bitmap AND not pinned by an active snapshot.
    pub fn free_count_with_pinned(&self, pinned: Option<&[u8; BLOCK_SIZE]>) -> u32 {
        let Some(bs) = pinned else {
            return self.free_count;
        };
        let mut count = 0u32;
        for b in 0..self.total_blocks {
            if !bit_get(&self.bits, b) && !bit_get(bs, b) {
                count += 1;
            }
        }
        count
    }

    /// True if `[start, start + n)` lies within `total_blocks` and every
    /// block is free in the live bitmap AND unpinned by `pinned`.
    pub fn is_run_free_with_pinned(&self, start: u32, n: u32, pinned: Option<&[u8; BLOCK_SIZE]>) -> bool {
        if n == 0 {
            return false;
        }
        let Some(end) = start.checked_add(n) else {
            return false;
        };
        if end > self.total_blocks {
            return false;
        }
        for b in start..end {
            if bit_get(&self.bits, b) || pinned.is_some_and(|bs| bit_get(bs, b)) {
                return false;
            }
        }
        true
    }

    /// Count how many contiguous free+unpinned blocks start at `start`,
    /// capped at `max_n`.
    pub fn contiguous_free_from_with_pinned(&self, start: u32, max_n: u32, pinned: Option<&[u8; BLOCK_SIZE]>) -> u32 {
        let mut len = 0u32;
        while len < max_n {
            let Some(b) = start.checked_add(len) else {
                break;
            };
            if b >= self.total_blocks || bit_get(&self.bits, b) || pinned.is_some_and(|bs| bit_get(bs, b)) {
                break;
            }
            len += 1;
        }
        len
    }

    /// Claim the exact run `[start, start + n)` in-memory if every block is
    /// free and unpinned. Returns true on success.
    pub fn alloc_specific_run_with_pinned(&mut self, start: u32, n: u32, pinned: Option<&[u8; BLOCK_SIZE]>) -> bool {
        if !self.is_run_free_with_pinned(start, n, pinned) {
            return false;
        }
        for i in 0..n {
            self.mark_used(start + i);
        }
        true
    }

    /// Find either a first-fit contiguous run of `max_n` free+unpinned blocks,
    /// or (if none is that long) the longest available free+unpinned run
    /// (`1..max_n`). Returns `(start_lba, len)`.
    pub fn find_largest_run_with_pinned(&self, max_n: u32, pinned: Option<&[u8; BLOCK_SIZE]>) -> Option<(u32, u32)> {
        if max_n == 0 {
            return None;
        }
        let mut best: Option<(u32, u32)> = None;
        let mut run_start = 0u32;
        let mut run_len = 0u32;
        for b in 0..self.total_blocks {
            let blocked = bit_get(&self.bits, b) || pinned.is_some_and(|bs| bit_get(bs, b));
            if blocked {
                if run_len > 0 && best.is_none_or(|(_, bl)| run_len > bl) {
                    best = Some((run_start, run_len));
                }
                run_len = 0;
                continue;
            }
            if run_len == 0 {
                run_start = b;
            }
            run_len += 1;
            if run_len == max_n {
                return Some((run_start, run_len));
            }
        }
        if run_len > 0 && best.is_none_or(|(_, bl)| run_len > bl) {
            best = Some((run_start, run_len));
        }
        best
    }

    /// Allocate up to `max_n` contiguous free+unpinned blocks (first-fit if
    /// `max_n` fits, otherwise the longest available run). Marks used in-memory.
    pub fn alloc_run_up_to_with_pinned(&mut self, max_n: u32, pinned: Option<&[u8; BLOCK_SIZE]>) -> Option<(u32, u32)> {
        let (start, len) = self.find_largest_run_with_pinned(max_n, pinned)?;
        for i in 0..len {
            self.mark_used(start + i);
        }
        Some((start, len))
    }

    #[allow(dead_code)] // exposed for future fsck / df callers
    pub fn is_set(&self, block: u32) -> bool {
        block < self.total_blocks && bit_get(&self.bits, block)
    }

    /// Mark block as in use. No-op if already set.
    pub fn mark_used(&mut self, block: u32) {
        if block >= self.total_blocks {
            return;
        }
        if !bit_get(&self.bits, block) {
            bit_set(&mut self.bits, block, true);
            self.free_count -= 1;
            self.dirty = true;
        }
    }

    /// Mark block as free. No-op if already free.
    pub fn mark_free(&mut self, block: u32) {
        if block >= self.total_blocks {
            return;
        }
        if bit_get(&self.bits, block) {
            bit_set(&mut self.bits, block, false);
            self.free_count += 1;
            self.dirty = true;
        }
    }

    /// Find a contiguous run of `n` free blocks. First-fit linear
    /// scan — adequate for v1 workloads (small images, modest churn).
    /// Returns the LBA of the first block on success.
    pub fn find_run(&self, n: u32) -> Option<u32> {
        self.find_run_with_pinned(n, None)
    }

    /// Same as `find_run` but treats blocks set in `pinned` as also-
    /// in-use. Used by the snapshot-aware allocator when a snapshot
    /// is present at SNAPSHOT_LBA — its bitmap copy is the pin set.
    pub fn find_run_with_pinned(&self, n: u32, pinned: Option<&[u8; BLOCK_SIZE]>) -> Option<u32> {
        if n == 0 || n > self.total_blocks {
            return None;
        }
        let mut run_start: Option<u32> = None;
        let mut run_len: u32 = 0;
        for b in 0..self.total_blocks {
            let pinned_set = match pinned {
                Some(bs) => bit_get(bs, b),
                None => false,
            };
            if bit_get(&self.bits, b) || pinned_set {
                run_start = None;
                run_len = 0;
                continue;
            }
            if run_start.is_none() {
                run_start = Some(b);
                run_len = 0;
            }
            run_len += 1;
            if run_len == n {
                return run_start;
            }
        }
        None
    }

    /// Allocate a contiguous run. Convenience for find_run +
    /// mark_used range. Returns the first LBA on success.
    pub fn alloc_run(&mut self, n: u32) -> Option<u32> {
        let start = self.find_run(n)?;
        for i in 0..n {
            self.mark_used(start + i);
        }
        Some(start)
    }

    /// Snapshot-aware variant — skips blocks set in `pinned`.
    pub fn alloc_run_with_pinned(&mut self, n: u32, pinned: Option<&[u8; BLOCK_SIZE]>) -> Option<u32> {
        let start = self.find_run_with_pinned(n, pinned)?;
        for i in 0..n {
            self.mark_used(start + i);
        }
        Some(start)
    }

    pub fn free_run(&mut self, start: u32, n: u32) {
        for i in 0..n {
            self.mark_free(start + i);
        }
    }

    pub fn flush<D: BlockDevice + ?Sized>(&mut self, dev: &mut D) -> BlockResult<()> {
        if self.dirty {
            dev.write_block(BITMAP_LBA, &*self.bits)?;
            self.dirty = false;
        }
        Ok(())
    }
}

fn bit_get(bits: &[u8; BLOCK_SIZE], idx: u32) -> bool {
    if idx >= BITMAP_BITS {
        return false;
    }
    let byte = (idx / 8) as usize;
    let mask = 1u8 << (idx % 8);
    (bits[byte] & mask) != 0
}

fn bit_set(bits: &mut [u8; BLOCK_SIZE], idx: u32, v: bool) {
    if idx >= BITMAP_BITS {
        return;
    }
    let byte = (idx / 8) as usize;
    let mask = 1u8 << (idx % 8);
    if v {
        bits[byte] |= mask;
    } else {
        bits[byte] &= !mask;
    }
}
