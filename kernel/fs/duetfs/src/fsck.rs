// DuetFS fsck — consistency check + repair (v3).
//
// What it does (v3):
//   1. Walk every reachable node; rebuild the should-be bitmap;
//      diff against the on-disk bitmap.
//   2. Re-derive the per-node link_count from the dir-children
//      tables; flag mismatches.
//   3. Read every metadata + data block back, recompute its CRC,
//      and compare to the stored CRC table entry.
//   4. Optionally repair (rewrite the bitmap + CRC table + SB, and set
//      each named node's link_count to its derived dirent count).

use alloc::vec::Vec;

use crate::alloc_bitmap::BitmapAllocator;
use crate::block_dev::{BlockBuf, BlockDevice};
use crate::crc32::crc32;
use crate::format::{
    DirentBlock, IndirectExtentBlock, Node, BITMAP_LBA, BLOCK_SIZE, DIRENT_SLOT_BYTES, DIR_MAX_CHILDREN,
    LEGACY_DIR_MAX_CHILDREN, MAX_INLINE_EXTENTS, NODE_COUNT, NODE_KIND_DIR, NODE_KIND_FILE, NODE_KIND_SYMLINK,
    NODE_KIND_UNUSED, SUPERBLOCK_LBA,
};
use crate::fs::{compute_sb_crc, Fs, FsError, FsResult};
use crate::mkfs;
use crate::ops::{try_push, try_vec_with_capacity};
use crate::ops_dir::{count_duplicate_dirent_names, DirentDupKey};

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FsckReport {
    pub leaked_blocks: u32,
    pub missing_blocks: u32,
    pub orphan_nodes: u32,
    pub bad_extents: u32,
    pub repaired: u32,
    pub sb_crc_mismatch: u32,
    pub block_crc_mismatch: u32,
    pub link_count_mismatch: u32,
}

impl<'d, D: BlockDevice + ?Sized> Fs<'d, D> {
    pub fn fsck(&mut self, repair: bool) -> FsResult<FsckReport> {
        let mut report = FsckReport::default();
        let layout = self.layout;
        let mut want = BitmapAllocator::fresh(self.sb.total_blocks).map_err(|_| FsError::Io)?;
        let mut block0 = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
        let mut block = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;

        // Mark fixed regions (positions from the validated layout).
        want.mark_used(SUPERBLOCK_LBA);
        want.mark_used(BITMAP_LBA);
        for i in 0..layout.crc_table_blocks {
            want.mark_used(layout.crc_table_lba + i);
        }
        for i in 0..layout.node_table_blocks {
            want.mark_used(layout.node_table_lba + i);
        }
        for i in 0..layout.journal_blocks {
            want.mark_used(layout.journal_lba + i);
        }
        for i in 0..layout.snapshot_blocks {
            want.mark_used(layout.snapshot_lba + i);
        }

        // Reachability from the root dir. This is intentionally
        // separate from the bitmap rebuild below: repair does not
        // recycle orphan nodes yet, so the allocator still treats
        // their extents as pinned. The signal is explicit in
        // report.orphan_nodes until a future repair slice can clear
        // those nodes safely.
        // GAP: repair leaves orphan nodes (a crash mid create / unlink /
        // rename can strand one, by design a leak) allocated — revisit
        // when node clearing is journaled.
        let mut reachable = [false; NODE_COUNT as usize];
        let mut stack = [0u32; NODE_COUNT as usize];
        let mut top: usize = 0;
        if self.sb.root_node < self.sb.node_count && (self.sb.root_node as usize) < reachable.len() {
            reachable[self.sb.root_node as usize] = true;
            stack[top] = self.sb.root_node;
            top += 1;
        }
        while top > 0 {
            top -= 1;
            let id = stack[top];
            let node = self.read_node_raw(id)?;
            if node.kind != NODE_KIND_DIR || node.child_count == 0 {
                continue;
            }
            let dir_lbas = self.fsck_collect_dir_lbas_raw(&node)?;
            if dir_lbas.is_empty() {
                continue;
            }
            self.dev
                .read_block(dir_lbas[0], &mut *block0)
                .map_err(|_| FsError::Io)?;
            let single_block = node.extent_count == 1
                && node.extents[0].blocks == 1
                && node.indirect_extent_block == 0
                && dir_lbas.len() == 1;
            if single_block && !DirentBlock::has_magic(&block0) {
                let child_count = node.child_count.min(LEGACY_DIR_MAX_CHILDREN);
                for i in 0..child_count {
                    let off = (i as usize) * 4;
                    let cid = u32::from_le_bytes([block0[off], block0[off + 1], block0[off + 2], block0[off + 3]]);
                    if cid >= self.sb.node_count || (cid as usize) >= reachable.len() {
                        continue;
                    }
                    let child = self.read_node_raw(cid)?;
                    if child.kind != NODE_KIND_FILE && child.kind != NODE_KIND_DIR && child.kind != NODE_KIND_SYMLINK {
                        continue;
                    }
                    if !reachable[cid as usize] {
                        reachable[cid as usize] = true;
                        if top < stack.len() {
                            stack[top] = cid;
                            top += 1;
                        }
                    }
                }
            } else {
                for (blk_idx, &lba) in dir_lbas.iter().enumerate() {
                    let blk_ref: &[u8; BLOCK_SIZE] = if blk_idx == 0 {
                        &block0
                    } else {
                        self.dev.read_block(lba, &mut *block).map_err(|_| FsError::Io)?;
                        &block
                    };
                    let Some(entry_count) = DirentBlock::parse_header(blk_ref) else {
                        continue;
                    };
                    for s in 0..(entry_count as usize) {
                        let slot = DirentBlock::read_slot(blk_ref, s);
                        let cid = slot.node_id;
                        if cid >= self.sb.node_count || (cid as usize) >= reachable.len() {
                            continue;
                        }
                        let child = self.read_node_raw(cid)?;
                        if child.kind != NODE_KIND_FILE
                            && child.kind != NODE_KIND_DIR
                            && child.kind != NODE_KIND_SYMLINK
                        {
                            continue;
                        }
                        if !reachable[cid as usize] {
                            reachable[cid as usize] = true;
                            if top < stack.len() {
                                stack[top] = cid;
                                top += 1;
                            }
                        }
                    }
                }
            }
        }

        // Per-node refcount derived from dir entries (so we can
        // catch link_count drift).
        let mut ref_count = [0u32; NODE_COUNT as usize];

        for id in 0..self.sb.node_count {
            let node = self.read_node_raw(id)?;
            if node.kind == NODE_KIND_UNUSED {
                if node.indirect_extent_block != 0 {
                    report.bad_extents += 1;
                }
                continue;
            }
            if node.kind != NODE_KIND_FILE && node.kind != NODE_KIND_DIR && node.kind != NODE_KIND_SYMLINK {
                report.orphan_nodes += 1;
                if node.indirect_extent_block != 0 {
                    report.bad_extents += 1;
                }
                continue;
            }
            if node.extent_count as usize > MAX_INLINE_EXTENTS {
                report.bad_extents += 1;
            }
            let n_ext = (node.extent_count as usize).min(MAX_INLINE_EXTENTS);
            let mut capacity_bytes: u64 = 0;
            for i in 0..n_ext {
                let e = node.extents[i];
                if e.blocks == 0 {
                    continue;
                }
                if e.block < self.sb.data_lba
                    || e.block.checked_add(e.blocks).is_none()
                    || e.block + e.blocks > self.sb.total_blocks
                {
                    report.bad_extents += 1;
                    continue;
                }
                capacity_bytes = capacity_bytes.saturating_add((e.blocks as u64) * (BLOCK_SIZE as u64));
                for k in 0..e.blocks {
                    let b = e.block + k;
                    if want.is_set(b) {
                        // Two extents aliasing the same LBA (either within
                        // one node or across distinct inodes — hard links
                        // share an inode, never two separate inodes).
                        report.bad_extents += 1;
                        report.leaked_blocks += 1;
                    } else {
                        want.mark_used(b);
                    }
                }
            }

            // Validate single-level indirect extent block (when present).
            if node.indirect_extent_block != 0 {
                if !matches!(node.kind, NODE_KIND_FILE | NODE_KIND_DIR) {
                    report.bad_extents += 1;
                } else {
                    if node.extent_count as usize != MAX_INLINE_EXTENTS {
                        report.bad_extents += 1;
                    }
                    let ib = node.indirect_extent_block;
                    if ib < self.sb.data_lba || ib >= self.sb.total_blocks {
                        report.bad_extents += 1;
                    } else {
                        if want.is_set(ib) {
                            report.bad_extents += 1;
                            report.leaked_blocks += 1;
                        } else {
                            want.mark_used(ib);
                        }
                        self.dev.read_block(ib, &mut *block).map_err(|_| FsError::Io)?;
                        match IndirectExtentBlock::parse_header(&block) {
                            Some(ind_count) if ind_count >= 1 => {
                                for i in 0..(ind_count as usize) {
                                    let e = IndirectExtentBlock::read_extent(&block, i);
                                    if e.blocks == 0
                                        || e.block < self.sb.data_lba
                                        || e.block.checked_add(e.blocks).is_none()
                                        || e.block + e.blocks > self.sb.total_blocks
                                    {
                                        report.bad_extents += 1;
                                        continue;
                                    }
                                    capacity_bytes =
                                        capacity_bytes.saturating_add((e.blocks as u64) * (BLOCK_SIZE as u64));
                                    for k in 0..e.blocks {
                                        let b = e.block + k;
                                        if want.is_set(b) {
                                            report.bad_extents += 1;
                                            report.leaked_blocks += 1;
                                        } else {
                                            want.mark_used(b);
                                        }
                                    }
                                }
                                if (node.size_bytes as u64) > capacity_bytes {
                                    report.bad_extents += 1;
                                }
                            }
                            _ => {
                                report.bad_extents += 1;
                            }
                        }
                    }
                }
            } else if matches!(node.kind, NODE_KIND_FILE | NODE_KIND_DIR) && (node.size_bytes as u64) > capacity_bytes {
                report.bad_extents += 1;
            }

            // Account for per-node xattr block so fsck repair never frees a
            // live xattr extent while the node still references it.
            let xe = node.xattr_extent;
            if xe.blocks > 0 {
                if xe.blocks != 1
                    || xe.block < self.sb.data_lba
                    || xe.block.checked_add(xe.blocks).is_none()
                    || xe.block + xe.blocks > self.sb.total_blocks
                {
                    report.bad_extents += 1;
                } else if want.is_set(xe.block) {
                    report.bad_extents += 1;
                    report.leaked_blocks += 1;
                } else {
                    want.mark_used(xe.block);
                }
            }

            // For dirs, validate every directory block (both DDIR multi-block
            // directories and legacy single-block [u32] directories) and bump
            // referenced children's ref counters.
            if node.kind == NODE_KIND_DIR {
                if node.child_count > DIR_MAX_CHILDREN {
                    report.bad_extents += 1;
                }
                let dir_lbas = self.fsck_collect_dir_lbas_raw(&node)?;
                if node.extent_count == 0 || dir_lbas.is_empty() {
                    report.bad_extents += 1;
                    continue;
                }
                self.dev
                    .read_block(dir_lbas[0], &mut *block0)
                    .map_err(|_| FsError::Io)?;
                let single_block = node.extent_count == 1
                    && node.extents[0].blocks == 1
                    && node.indirect_extent_block == 0
                    && dir_lbas.len() == 1;
                if single_block && !DirentBlock::has_magic(&block0) {
                    let word0 = u32::from_le_bytes([block0[0], block0[1], block0[2], block0[3]]);
                    let legacy_size_ok = node.child_count <= LEGACY_DIR_MAX_CHILDREN
                        && Some(node.size_bytes) == node.child_count.checked_mul(4);
                    let empty_magic_ok = node.child_count > 0 || word0 < self.sb.node_count;
                    if !legacy_size_ok || !empty_magic_ok {
                        report.bad_extents += 1;
                        continue;
                    }
                    for i in 0..node.child_count {
                        let off = (i as usize) * 4;
                        let cid = u32::from_le_bytes([block0[off], block0[off + 1], block0[off + 2], block0[off + 3]]);
                        if cid >= self.sb.node_count || (cid as usize) >= ref_count.len() {
                            report.bad_extents += 1;
                            continue;
                        }
                        let child = self.read_node_raw(cid)?;
                        if !matches!(child.kind, NODE_KIND_FILE | NODE_KIND_DIR | NODE_KIND_SYMLINK) {
                            report.bad_extents += 1;
                            continue;
                        }
                        ref_count[cid as usize] += 1;
                    }
                } else {
                    if Some(node.size_bytes) != node.child_count.checked_mul(DIRENT_SLOT_BYTES as u32) {
                        report.bad_extents += 1;
                    }
                    let mut sum_entries = 0u32;
                    let mut keys: Vec<DirentDupKey> =
                        try_vec_with_capacity((node.child_count as usize).min(DIR_MAX_CHILDREN as usize))?;
                    for (blk_idx, &lba) in dir_lbas.iter().enumerate() {
                        let blk_ref: &[u8; BLOCK_SIZE] = if blk_idx == 0 {
                            &block0
                        } else {
                            self.dev.read_block(lba, &mut *block).map_err(|_| FsError::Io)?;
                            &block
                        };
                        let Some(entry_count) = DirentBlock::parse_header(blk_ref) else {
                            report.bad_extents += 1;
                            continue;
                        };
                        sum_entries = sum_entries.saturating_add(entry_count);
                        let blk_u16 = u16::try_from(blk_idx).ok();
                        for s in 0..(entry_count as usize) {
                            let slot = DirentBlock::read_slot(blk_ref, s);
                            if !slot.is_valid(self.sb.node_count) {
                                report.bad_extents += 1;
                                continue;
                            }
                            let cid = slot.node_id;
                            let child = self.read_node_raw(cid)?;
                            if !matches!(child.kind, NODE_KIND_FILE | NODE_KIND_DIR | NODE_KIND_SYMLINK) {
                                report.bad_extents += 1;
                                continue;
                            }
                            if (cid as usize) < ref_count.len() {
                                ref_count[cid as usize] += 1;
                            }
                            if let Some(b16) = blk_u16 {
                                let nb = slot.name_bytes();
                                try_push(
                                    &mut keys,
                                    DirentDupKey {
                                        hash: crc32(nb),
                                        blk_idx: b16,
                                        slot_idx: s as u8,
                                        name_len: nb.len() as u8,
                                    },
                                )?;
                            }
                        }
                    }
                    if sum_entries != node.child_count {
                        report.bad_extents += 1;
                    }
                    let dups = count_duplicate_dirent_names(&mut keys, |b, dst| {
                        self.dev.read_block(dir_lbas[b as usize], dst).map_err(|_| FsError::Io)
                    })?;
                    report.bad_extents = report.bad_extents.saturating_add(dups);
                }
            }
        }

        // Repair may LOWER a link_count to the derived name count only when
        // the walk counted every dirent: a skipped block or slot (any
        // bad_extents, which also covers a directory whose extents could
        // not be loaded) may hold a name the count still has to cover, and
        // lowering under a live name lets one unlink free an inode another
        // name points at. Raising is always safe.
        let dirent_walk_complete = report.bad_extents == 0;

        // Re-walk: compare derived ref_count to each node's
        // link_count and flag nodes that are either unreachable from
        // root or whose parent_id chain never reaches root (cycle,
        // invalid parent, or non-dir parent). The root dir has
        // link_count=1 (self-loop), not derived from any parent's
        // child list, so skip it.
        for id in 0..self.sb.node_count {
            let node = self.read_node_raw(id)?;
            if node.kind == 0 || id == self.sb.root_node {
                continue;
            }
            if node.kind != NODE_KIND_FILE && node.kind != NODE_KIND_DIR && node.kind != NODE_KIND_SYMLINK {
                continue;
            }
            let derived = ref_count[id as usize];
            if derived != node.link_count {
                report.link_count_mismatch += 1;
                // link / cross-dir rename raise link_count before adding
                // the second name (ops.rs), so a crash mid-operation leaves
                // an over-count. Repair sets the count to the names that
                // exist (lowering only after a complete walk, see above).
                // derived == 0 is an orphan (not recycled yet, see the
                // reachability note above); a node whose other fields fail
                // validation (write_node: Invalid) is left alone.
                let may_set = derived > node.link_count || dirent_walk_complete;
                if repair && derived > 0 && may_set && !self.dev.is_read_only() {
                    let mut fixed = node;
                    fixed.link_count = derived;
                    match self.write_node(id, &fixed) {
                        Ok(()) | Err(FsError::Invalid) => {}
                        Err(e) => return Err(e),
                    }
                }
            }

            let mut parent_ok = false;
            let mut seen = [false; NODE_COUNT as usize];
            let mut cur = node.parent_id;
            for _ in 0..self.sb.node_count {
                if cur == self.sb.root_node {
                    parent_ok = true;
                    break;
                }
                if cur >= self.sb.node_count || (cur as usize) >= seen.len() || seen[cur as usize] {
                    break;
                }
                seen[cur as usize] = true;
                let parent = self.read_node_raw(cur)?;
                if parent.kind != NODE_KIND_DIR {
                    break;
                }
                cur = parent.parent_id;
            }
            if !reachable[id as usize] || !parent_ok {
                report.orphan_nodes += 1;
            }
        }

        // Diff bitmap.
        for b in 0..self.sb.total_blocks {
            let on_disk = self.bitmap.is_set(b);
            let should = want.is_set(b);
            if on_disk && !should {
                report.leaked_blocks += 1;
            } else if !on_disk && should {
                report.missing_blocks += 1;
            }
        }

        // Per-block CRC verification. Only checks blocks the
        // metadata thinks are in use — unallocated blocks have no
        // CRC entry (table defaults to 0) but their on-disk bytes
        // are arbitrary, so verifying them produces false mismatches.
        // Journal blocks are mutated by every metadata commit (and
        // the descriptor itself by every open via replay's clear) —
        // their CRC entries can't track those updates without
        // doubling the I/O on every write. The journal's own
        // descriptor CRC + payload CRCs cover its integrity instead,
        // so skip the journal range here.
        for b in 0..self.sb.total_blocks {
            // The CRC table can't cover itself (circular). Its entries
            // for every CRC-table LBA must stay 0 (the v3 sentinel,
            // now across all crc_table_blocks); a non-zero one means
            // the table was scribbled on — count it as a mismatch.
            if layout.is_crc_table_lba(b) {
                if self.crc_table.get(b).unwrap_or(0) != 0 {
                    report.block_crc_mismatch += 1;
                }
                continue;
            }
            if layout.is_journal_lba(b) {
                continue;
            }
            // Snapshot blocks change on snapshot_create / restore;
            // their CRC is implicit in the snapshot SB copy at
            // snapshot_lba, not the live crc_table entry.
            if layout.is_snapshot_lba(b) {
                continue;
            }
            if !want.is_set(b) {
                continue;
            }
            self.dev.read_block(b, &mut *block).map_err(|_| FsError::Io)?;
            let want_crc = self.crc_table.get(b).unwrap_or(0);
            let got_crc = crc32(&*block);
            if want_crc != got_crc {
                report.block_crc_mismatch += 1;
            }
        }

        if repair {
            if self.dev.is_read_only() {
                return Err(FsError::ReadOnly);
            }
            // Refuse to replace the live allocation bitmap while any extent
            // remains unresolved (e.g. a corrupt indirect-extent header), since
            // `want` omits blocks those extents may still own.
            if report.bad_extents > 0 {
                return Ok(report);
            }
            self.bitmap = want;
            self.bitmap.flush(self.dev).map_err(|_| FsError::Io)?;
            self.sb.free_blocks = self.bitmap.free_count();
            self.sb.sb_crc32 = compute_sb_crc(&self.sb);
            // Rewrite the SB BEFORE we hash it for the CRC table —
            // otherwise the entry captures the pre-repair contents
            // and the next clean pass reports a CRC mismatch.
            mkfs::rewrite_superblock(self.dev, &self.sb)?;
            self.dev.flush().map_err(|_| FsError::Io)?;
            // Rebuild every CRC entry by reading + hashing. The
            // journal range tracks its own CRC inside the descriptor
            // — leave its crc_table entries pointing at whatever the
            // current bytes hash to, but the verifier above skips
            // them so the entry's value doesn't matter.
            for b in 0..self.sb.total_blocks {
                if layout.is_crc_table_lba(b) {
                    self.crc_table.set(b, 0);
                    continue;
                }
                self.dev.read_block(b, &mut *block).map_err(|_| FsError::Io)?;
                self.crc_table.set(b, crc32(&*block));
            }
            self.crc_table.flush(self.dev).map_err(|_| FsError::Io)?;
            self.dev.flush().map_err(|_| FsError::Io)?;
            self.bitmap_corrupt = false;
            report.repaired = 1;
        }

        Ok(report)
    }

    /// Collect all in-range physical data block LBAs belonging to directory
    /// `node` across inline + valid indirect extents (raw reads, bounded by
    /// volume data blocks so corrupt extents never DoS `fsck`).
    fn fsck_collect_dir_lbas_raw(&self, node: &Node) -> FsResult<Vec<u32>> {
        let max_data = self.sb.total_blocks.saturating_sub(self.sb.data_lba) as usize;
        let mut lbas: Vec<u32> = Vec::new();
        let n_ext = (node.extent_count as usize).min(MAX_INLINE_EXTENTS);
        for i in 0..n_ext {
            let e = node.extents[i];
            if e.blocks == 0
                || e.block < self.sb.data_lba
                || e.block.checked_add(e.blocks).is_none()
                || e.block + e.blocks > self.sb.total_blocks
            {
                continue;
            }
            for k in 0..e.blocks {
                if lbas.len() >= max_data {
                    return Ok(lbas);
                }
                try_push(&mut lbas, e.block + k)?;
            }
        }
        if node.indirect_extent_block != 0
            && node.extent_count as usize == MAX_INLINE_EXTENTS
            && node.indirect_extent_block >= self.sb.data_lba
            && node.indirect_extent_block < self.sb.total_blocks
        {
            let mut ib_buf = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
            self.dev
                .read_block(node.indirect_extent_block, &mut *ib_buf)
                .map_err(|_| FsError::Io)?;
            if let Some(ind_count) = IndirectExtentBlock::parse_header(&ib_buf) {
                for i in 0..(ind_count as usize) {
                    let e = IndirectExtentBlock::read_extent(&ib_buf, i);
                    if e.blocks == 0
                        || e.block < self.sb.data_lba
                        || e.block.checked_add(e.blocks).is_none()
                        || e.block + e.blocks > self.sb.total_blocks
                    {
                        continue;
                    }
                    for k in 0..e.blocks {
                        if lbas.len() >= max_data {
                            return Ok(lbas);
                        }
                        try_push(&mut lbas, e.block + k)?;
                    }
                }
            }
        }
        Ok(lbas)
    }
}
