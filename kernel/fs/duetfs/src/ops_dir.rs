// DuetFS — directory operations (separate dirent table + multi-block dirs).
//
// Directory storage (`DDIR` format):
//   - A directory's blocks are stored across its unified extent list
//     (inline `extents[..MAX_INLINE_EXTENTS]` plus optional single-level
//     `indirect_extent_block`, up to `MAX_TOTAL_EXTENTS = 518` extents).
//   - Each 4 KiB directory block starts with a 16-byte `DDIR` header
//     (`magic = "DDIR"`, `entry_count`, `reserved = [0, 0]`) followed by
//     56 fixed 72-byte `DirentSlot` entries (`node_id`, `name_len`,
//     `flags = 0`, `name[64]`), holding up to `DIR_MAX_CHILDREN = 29,008`
//     named dirents per directory.
//   - Hard links (`link("/a", "/b")`) store independent dirent names
//     pointing to the same inode without mutating `Node::name`.
//   - Legacy v1..v9 single-block `[u32; 1024]` directories remain
//     readable (lookup, readdir, fsck) and are transparently migrated
//     in-place via CoW + journal on their first mutation.
//   - Directory mutations that modify unpinned blocks without changing
//     the extent list commit atomically through the journal in place
//     (preserving block 0's LBA when unpinned). Any mutation touching a
//     snapshot-pinned block, growing/shrinking blocks, changing extents,
//     or migrating from legacy format uses journaled Copy-on-Write so
//     snapshots and crash recovery always see consistent directory
//     contents and CRCs.

use alloc::vec::Vec;

use crate::block_dev::{BlockBuf, BlockDevice};
use crate::crc32::crc32;
use crate::format::{
    is_valid_dirent_name, DirentBlock, Extent, IndirectExtentBlock, Node, BLOCK_SIZE, DIRENT_SLOTS_PER_BLOCK,
    DIRENT_SLOT_BYTES, DIR_MAX_CHILDREN, LEGACY_DIR_MAX_CHILDREN, MAX_INLINE_EXTENTS, MAX_TOTAL_EXTENTS, NAME_MAX,
    NODE_KIND_DIR, NODE_KIND_SYMLINK, NODE_KIND_UNUSED, SYMLINK_TARGET_MAX,
};
use crate::fs::{Fs, FsError, FsResult};
use crate::ops::{
    plan_cow_extents, total_blocks_of, try_push, try_vec_with_capacity, undo_alloc_runs, CowPlan, ExtentCursor,
    Resolved,
};

/// One directory child surfaced by `Fs::readdir` and `ffi::duetfs_readdir`.
/// `name` is NUL-padded to `NAME_MAX`; `name_len` is the valid byte count.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub struct DirEntryInfo {
    pub node_id: u32,
    pub kind: u32,
    pub size_bytes: u32,
    pub name_len: u32,
    pub name: [u8; NAME_MAX],
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirFormat {
    Legacy,
    Ddir,
}

/// Compact 8-byte key for O(N log N) duplicate-name detection across all
/// blocks of a multi-block `DDIR` directory without buffering every name.
#[derive(Clone, Copy)]
pub(crate) struct DirentDupKey {
    pub(crate) hash: u32,
    pub(crate) blk_idx: u16,
    pub(crate) slot_idx: u8,
    pub(crate) name_len: u8,
}

/// One name whose `(crc32, name_len)` another name in the directory shares.
#[derive(Clone, Copy)]
struct SuspectName {
    class: u32,
    blk_idx: u16,
    slot_idx: u8,
    chunk: u64,
}

/// Name bytes compared per pass of `count_duplicate_dirent_names`.
const DUP_CHUNK_BYTES: usize = core::mem::size_of::<u64>();

/// Split every class of `v` (sorted by class and chunk) into the names whose
/// chunks are equal too, drop names that are now alone, and number the classes
/// from 0. Returns how many are left.
fn split_suspect_classes(v: &mut Vec<SuspectName>) -> u32 {
    let mut classes = 0u32;
    let mut kept = 0usize;
    let mut i = 0usize;
    while i < v.len() {
        let mut end = i + 1;
        while end < v.len() && (v[end].class, v[end].chunk) == (v[i].class, v[i].chunk) {
            end += 1;
        }
        if end - i >= 2 {
            for k in i..end {
                v[kept] = SuspectName { class: classes, ..v[k] };
                kept += 1;
            }
            classes += 1;
        }
        i = end;
    }
    v.truncate(kept);
    classes
}

/// Count duplicate dirent names across all blocks referenced by `keys`.
/// Only names that share `(crc32(name), name_len)` with another one are read
/// back, and they are compared byte for byte, so there are zero false
/// positives and zero false negatives.
///
/// CRC32 is not collision-resistant: any number of valid names can share one.
/// So names are not compared in pairs. Each pass reads the next eight bytes of
/// all remaining names, block by block, and splits the classes by them: at most
/// `NAME_MAX / 8` passes over the directory, whatever the names are.
pub(crate) fn count_duplicate_dirent_names<F>(keys: &mut [DirentDupKey], mut read_block: F) -> FsResult<u32>
where
    F: FnMut(u16, &mut [u8; BLOCK_SIZE]) -> FsResult<()>,
{
    keys.sort_unstable_by_key(|k| (k.hash, k.name_len));
    let same = |a: &DirentDupKey, b: &DirentDupKey| (a.hash, a.name_len) == (b.hash, b.name_len);
    let is_suspect =
        |i: usize| (i > 0 && same(&keys[i], &keys[i - 1])) || (i + 1 < keys.len() && same(&keys[i], &keys[i + 1]));
    let count = (0..keys.len()).filter(|&i| is_suspect(i)).count();
    if count == 0 {
        return Ok(0);
    }

    let mut suspects: Vec<SuspectName> = try_vec_with_capacity(count)?;
    let mut max_len = 0usize;
    let mut class = 0u32;
    for (i, k) in keys.iter().enumerate() {
        if i > 0 && !same(k, &keys[i - 1]) {
            class += 1;
        }
        if is_suspect(i) {
            max_len = max_len.max(k.name_len as usize);
            try_push(
                &mut suspects,
                SuspectName {
                    class,
                    blk_idx: k.blk_idx,
                    slot_idx: k.slot_idx,
                    chunk: 0,
                },
            )?;
        }
    }

    let mut buf = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
    let mut classes = 0u32;
    for off in (0..max_len).step_by(DUP_CHUNK_BYTES) {
        suspects.sort_unstable_by_key(|s| (s.blk_idx, s.slot_idx));
        let mut loaded = None;
        for s in suspects.iter_mut() {
            if loaded != Some(s.blk_idx) {
                read_block(s.blk_idx, &mut buf)?;
                loaded = Some(s.blk_idx);
            }
            let slot = DirentBlock::read_slot(&buf, s.slot_idx as usize);
            let mut chunk = [0u8; DUP_CHUNK_BYTES];
            for (dst, src) in chunk.iter_mut().zip(slot.name_bytes().iter().skip(off)) {
                *dst = *src;
            }
            s.chunk = u64::from_le_bytes(chunk);
        }
        suspects.sort_unstable_by_key(|s| (s.class, s.chunk));
        classes = split_suspect_classes(&mut suspects);
        if classes == 0 {
            return Ok(0);
        }
    }
    // Every class that is left is one name, stored as often as it has members.
    Ok(suspects.len() as u32 - classes)
}

/// Map logical block index `logical_blk` to its physical LBA across `extents`.
pub(crate) fn extent_lba_at(extents: &[Extent], logical_blk: u32) -> FsResult<u32> {
    let mut walked = 0u32;
    for &ext in extents {
        let end = walked.checked_add(ext.blocks).ok_or(FsError::Corrupt)?;
        if logical_blk < end {
            return ext.block.checked_add(logical_blk - walked).ok_or(FsError::Corrupt);
        }
        walked = end;
    }
    Err(FsError::Corrupt)
}

fn extents_contain_lba(extents: &[Extent], lba: u32) -> bool {
    for &ext in extents {
        if lba >= ext.block && lba < ext.block.saturating_add(ext.blocks) {
            return true;
        }
    }
    false
}

/// Small in-memory working set of at most 3 modified directory blocks so
/// same-dir replacement renames handle overlapping block indices cleanly.
struct DirBlockSet {
    entries: Vec<(u32, BlockBuf)>,
}

impl DirBlockSet {
    fn new(cap: usize) -> FsResult<Self> {
        Ok(Self {
            entries: try_vec_with_capacity(cap)?,
        })
    }

    fn get_or_load<D: BlockDevice + ?Sized>(
        &mut self,
        fs: &Fs<'_, D>,
        exts: &[Extent],
        blk_idx: u32,
    ) -> FsResult<&mut [u8; BLOCK_SIZE]> {
        if let Some(pos) = self.entries.iter().position(|(b, _)| *b == blk_idx) {
            return Ok(&mut self.entries[pos].1);
        }
        let lba = extent_lba_at(exts, blk_idx)?;
        let mut buf = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
        fs.read_data_block(lba, &mut *buf)?;
        try_push(&mut self.entries, (blk_idx, buf))?;
        let last = self.entries.len() - 1;
        Ok(&mut self.entries[last].1)
    }

    fn remove_block(&mut self, blk_idx: u32) {
        if let Some(pos) = self.entries.iter().position(|(b, _)| *b == blk_idx) {
            self.entries.swap_remove(pos);
        }
    }

    fn into_sorted(mut self) -> Vec<(u32, BlockBuf)> {
        self.entries.sort_unstable_by_key(|(b, _)| *b);
        self.entries
    }
}

/// Nodes read so far by one directory walk. Thousands of entries can name the
/// same few nodes; each node is read and checked once.
struct NodeMemo {
    nodes: Vec<Option<Node>>,
}

impl NodeMemo {
    fn new(node_count: u32) -> FsResult<Self> {
        // `open` accepts only volumes with NODE_COUNT nodes, so this is small.
        let mut nodes = try_vec_with_capacity(node_count as usize)?;
        nodes.resize(node_count as usize, None);
        Ok(Self { nodes })
    }

    fn get<D: BlockDevice + ?Sized>(&mut self, fs: &Fs<'_, D>, id: u32) -> FsResult<Node> {
        let slot = self.nodes.get_mut(id as usize).ok_or(FsError::NotFound)?;
        match slot {
            Some(node) => Ok(*node),
            None => Ok(*slot.insert(fs.read_node(id)?)),
        }
    }
}

struct DirentLocation {
    blk_idx: u32,
    slot_idx: usize,
    node_id: u32,
}

impl<'d, D: BlockDevice + ?Sized> Fs<'d, D> {
    /// Classify a directory's on-disk format from its node, validated extent
    /// list, and already-read block 0. Rejects corrupted `DDIR` headers or
    /// mismatched `size_bytes` instead of misclassifying them as legacy.
    pub(crate) fn detect_dir_format(
        &self,
        dir: &Node,
        exts: &[Extent],
        first_block: &[u8; BLOCK_SIZE],
    ) -> FsResult<DirFormat> {
        if exts.is_empty() {
            return Err(FsError::Corrupt);
        }
        let single_block = exts.len() == 1 && exts[0].blocks == 1 && dir.indirect_extent_block == 0;
        let ddir_size = dir.child_count.checked_mul(DIRENT_SLOT_BYTES as u32);
        if !single_block {
            if DirentBlock::parse_header(first_block).is_none() || ddir_size != Some(dir.size_bytes) {
                return Err(FsError::Corrupt);
            }
            return Ok(DirFormat::Ddir);
        }

        if DirentBlock::has_magic(first_block) {
            let count = DirentBlock::parse_header(first_block).ok_or(FsError::Corrupt)?;
            if count != dir.child_count || ddir_size != Some(dir.size_bytes) {
                return Err(FsError::Corrupt);
            }
            return Ok(DirFormat::Ddir);
        }

        let legacy_size = dir.child_count.checked_mul(core::mem::size_of::<u32>() as u32);
        if dir.child_count > LEGACY_DIR_MAX_CHILDREN || legacy_size != Some(dir.size_bytes) {
            return Err(FsError::Corrupt);
        }
        if dir.child_count == 0 {
            // A genuine legacy empty directory starts with either 0 or a
            // leftover `< node_count` child ID; anything >= node_count is a
            // corrupted DDIR magic (e.g., flipped bit in "DDIR").
            let word0 = u32::from_le_bytes([first_block[0], first_block[1], first_block[2], first_block[3]]);
            if word0 >= self.sb.node_count {
                return Err(FsError::Corrupt);
            }
        }
        Ok(DirFormat::Legacy)
    }

    /// Look up `name` in directory `dir` (supports both multi-block `DDIR`
    /// directories and legacy single-block `[u32]` directories).
    pub(crate) fn find_in_dir(&self, dir: &Node, name: &[u8]) -> FsResult<Resolved> {
        if dir.kind != NODE_KIND_DIR {
            return Err(FsError::NotADir);
        }
        let exts = self.load_node_extents(dir)?;
        let total_blocks = total_blocks_of(&exts)?;
        if total_blocks == 0 {
            return Err(FsError::Corrupt);
        }
        let lba0 = extent_lba_at(&exts, 0)?;
        let mut block = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
        self.read_data_block(lba0, &mut *block)?;
        match self.detect_dir_format(dir, &exts, &block)? {
            DirFormat::Legacy => {
                for i in 0..dir.child_count {
                    let off = (i as usize) * 4;
                    let id = u32::from_le_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
                    if id >= self.sb.node_count {
                        return Err(FsError::Corrupt);
                    }
                    let child = self.read_node(id)?;
                    if child.kind != NODE_KIND_UNUSED && child.name_bytes() == name {
                        return Ok(Resolved {
                            node_id: id,
                            node: child,
                        });
                    }
                }
                Err(FsError::NotFound)
            }
            DirFormat::Ddir => {
                let mut total_seen = 0u32;
                let mut cur = ExtentCursor::new(&exts);
                for blk_idx in 0..total_blocks {
                    let lba = cur.next_lba().ok_or(FsError::Corrupt)?;
                    if blk_idx > 0 {
                        self.read_data_block(lba, &mut *block)?;
                    }
                    let count = DirentBlock::parse_header(&block).ok_or(FsError::Corrupt)?;
                    total_seen = total_seen.checked_add(count).ok_or(FsError::Corrupt)?;
                    if total_seen > dir.child_count {
                        return Err(FsError::Corrupt);
                    }
                    for s in 0..(count as usize) {
                        let slot = DirentBlock::read_slot(&block, s);
                        if !slot.is_valid(self.sb.node_count) {
                            return Err(FsError::Corrupt);
                        }
                        if slot.name_bytes() == name {
                            let child = self.read_node(slot.node_id)?;
                            if child.kind == NODE_KIND_UNUSED {
                                return Err(FsError::Corrupt);
                            }
                            return Ok(Resolved {
                                node_id: slot.node_id,
                                node: child,
                            });
                        }
                    }
                }
                if total_seen != dir.child_count {
                    return Err(FsError::Corrupt);
                }
                Err(FsError::NotFound)
            }
        }
    }

    /// Enumerate directory entries of `dir_id` starting at logical index
    /// `start_index`, emitting up to `max_entries` `DirEntryInfo` records via
    /// `emit`. Returns the count emitted (`0` once `start_index >= child_count`).
    ///
    /// Validates every `DDIR` block (header, slots, `child_count` sum, live
    /// target nodes, and duplicate names across all blocks) before emitting
    /// any entry so corrupt directories fail closed with `FsError::Corrupt`.
    pub fn readdir<F>(&self, dir_id: u32, start_index: u32, max_entries: usize, mut emit: F) -> FsResult<usize>
    where
        F: FnMut(DirEntryInfo),
    {
        let dir = self.read_node(dir_id)?;
        if dir.kind != NODE_KIND_DIR {
            return Err(FsError::NotADir);
        }
        let exts = self.load_node_extents(&dir)?;
        let total_blocks = total_blocks_of(&exts)?;
        if total_blocks == 0 {
            return Err(FsError::Corrupt);
        }
        let lba0 = extent_lba_at(&exts, 0)?;
        let mut block = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
        self.read_data_block(lba0, &mut *block)?;

        let want = if start_index >= dir.child_count {
            0usize
        } else {
            ((dir.child_count - start_index) as usize).min(max_entries)
        };
        let mut page: Vec<DirEntryInfo> = try_vec_with_capacity(want)?;
        let mut nodes = NodeMemo::new(self.sb.node_count)?;

        match self.detect_dir_format(&dir, &exts, &block)? {
            DirFormat::Legacy => {
                for i in 0..dir.child_count {
                    let off = (i as usize) * 4;
                    let id = u32::from_le_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
                    if id >= self.sb.node_count {
                        return Err(FsError::Corrupt);
                    }
                    let child = nodes.get(self, id)?;
                    if child.kind == NODE_KIND_UNUSED {
                        return Err(FsError::Corrupt);
                    }
                    if i >= start_index && page.len() < want {
                        let nb = child.name_bytes();
                        let mut name = [0u8; NAME_MAX];
                        name[..nb.len()].copy_from_slice(nb);
                        page.push(DirEntryInfo {
                            node_id: id,
                            kind: child.kind,
                            size_bytes: child.size_bytes,
                            name_len: nb.len() as u32,
                            name,
                        });
                    }
                }
            }
            DirFormat::Ddir => {
                let mut keys: Vec<DirentDupKey> = try_vec_with_capacity(dir.child_count as usize)?;
                let mut total_seen = 0u32;
                let mut cur = ExtentCursor::new(&exts);
                for blk_idx in 0..total_blocks {
                    let lba = cur.next_lba().ok_or(FsError::Corrupt)?;
                    if blk_idx > 0 {
                        self.read_data_block(lba, &mut *block)?;
                    }
                    let count = DirentBlock::parse_header(&block).ok_or(FsError::Corrupt)?;
                    let blk_u16 = u16::try_from(blk_idx).map_err(|_| FsError::Corrupt)?;
                    for s in 0..(count as usize) {
                        let slot = DirentBlock::read_slot(&block, s);
                        if !slot.is_valid(self.sb.node_count) {
                            return Err(FsError::Corrupt);
                        }
                        let child = nodes.get(self, slot.node_id)?;
                        if child.kind == NODE_KIND_UNUSED {
                            return Err(FsError::Corrupt);
                        }
                        let nb = slot.name_bytes();
                        try_push(
                            &mut keys,
                            DirentDupKey {
                                hash: crc32(nb),
                                blk_idx: blk_u16,
                                slot_idx: s as u8,
                                name_len: nb.len() as u8,
                            },
                        )?;
                        if total_seen >= start_index && page.len() < want {
                            let mut name = [0u8; NAME_MAX];
                            name[..nb.len()].copy_from_slice(nb);
                            page.push(DirEntryInfo {
                                node_id: slot.node_id,
                                kind: child.kind,
                                size_bytes: child.size_bytes,
                                name_len: nb.len() as u32,
                                name,
                            });
                        }
                        total_seen = total_seen.checked_add(1).ok_or(FsError::Corrupt)?;
                        if total_seen > dir.child_count {
                            return Err(FsError::Corrupt);
                        }
                    }
                }
                if total_seen != dir.child_count {
                    return Err(FsError::Corrupt);
                }
                let dups = count_duplicate_dirent_names(&mut keys, |b, dst| {
                    let lba = extent_lba_at(&exts, b as u32)?;
                    self.read_data_block(lba, dst)
                })?;
                if dups > 0 {
                    return Err(FsError::Corrupt);
                }
            }
        }

        let produced = page.len();
        for entry in page {
            emit(entry);
        }
        Ok(produced)
    }

    /// True if directory `dir_id` currently contains at least one dirent
    /// referencing `target_id` whose name is not `except` (pass `&[]` to
    /// count every dirent: a stored name is never empty). Used to keep
    /// `Node::parent_id` pointing at a live parent directory after hard-link
    /// unlinks or cross-dir renames.
    pub(crate) fn dir_contains_node(&self, dir_id: u32, target_id: u32, except: &[u8]) -> FsResult<bool> {
        let dir = self.read_node(dir_id)?;
        if dir.kind != NODE_KIND_DIR || dir.child_count == 0 {
            return Ok(false);
        }
        let exts = self.load_node_extents(&dir)?;
        let total_blocks = total_blocks_of(&exts)?;
        let lba0 = extent_lba_at(&exts, 0)?;
        let mut block = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
        self.read_data_block(lba0, &mut *block)?;
        match self.detect_dir_format(&dir, &exts, &block)? {
            DirFormat::Legacy => {
                for i in 0..dir.child_count {
                    let off = (i as usize) * 4;
                    let id = u32::from_le_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
                    // A legacy entry is named by the child node itself.
                    if id == target_id && (except.is_empty() || self.read_node(id)?.name_bytes() != except) {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            DirFormat::Ddir => {
                let mut cur = ExtentCursor::new(&exts);
                for blk_idx in 0..total_blocks {
                    let lba = cur.next_lba().ok_or(FsError::Corrupt)?;
                    if blk_idx > 0 {
                        self.read_data_block(lba, &mut *block)?;
                    }
                    let count = DirentBlock::parse_header(&block).ok_or(FsError::Corrupt)?;
                    for s in 0..(count as usize) {
                        let slot = DirentBlock::read_slot(&block, s);
                        if slot.node_id == target_id && slot.name_bytes() != except {
                            return Ok(true);
                        }
                    }
                }
                Ok(false)
            }
        }
    }

    /// Find any live directory node that will still hold a dirent pointing
    /// to `target_id` once the dirent `(prefer_dir_id, removed)` is gone,
    /// checking `prefer_dir_id` first (another name there keeps it). Asked
    /// before the removal, because the count drop that needs the answer
    /// rides in the removal's own txn (`NodeFold`, triage B6).
    pub(crate) fn find_any_parent_dir_for(
        &self,
        target_id: u32,
        prefer_dir_id: u32,
        removed: &[u8],
    ) -> FsResult<Option<u32>> {
        if self.dir_contains_node(prefer_dir_id, target_id, removed)? {
            return Ok(Some(prefer_dir_id));
        }
        for id in 0..self.sb.node_count {
            if id == prefer_dir_id {
                continue;
            }
            let node = self.read_node(id)?;
            if node.kind == NODE_KIND_DIR && node.child_count > 0 && self.dir_contains_node(id, target_id, &[])? {
                return Ok(Some(id));
            }
        }
        Ok(None)
    }

    /// Transparently migrate a legacy `[u32; 1024]` directory to `DDIR` format
    /// using journaled Copy-on-Write before mutating it. No-op for directories
    /// that are already in `DDIR` format.
    pub(crate) fn ensure_ddir(&mut self, dir_id: u32) -> FsResult<()> {
        let dir = self.read_node(dir_id)?;
        if dir.kind != NODE_KIND_DIR {
            return Err(FsError::NotADir);
        }
        let exts = self.load_node_extents(&dir)?;
        let lba0 = extent_lba_at(&exts, 0)?;
        let mut block0 = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
        self.read_data_block(lba0, &mut *block0)?;
        if self.detect_dir_format(&dir, &exts, &block0)? == DirFormat::Ddir {
            return Ok(());
        }

        let child_count = dir.child_count;
        let num_blocks = (child_count as usize).div_ceil(DIRENT_SLOTS_PER_BLOCK).max(1);
        let mut new_blocks: Vec<(u32, BlockBuf)> = try_vec_with_capacity(num_blocks)?;
        for b in 0..num_blocks {
            let mut blk = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
            DirentBlock::init_empty(&mut blk);
            new_blocks.push((b as u32, blk));
        }

        let mut keys: Vec<DirentDupKey> = try_vec_with_capacity(child_count as usize)?;
        for i in 0..child_count {
            let off = (i as usize) * 4;
            let cid = u32::from_le_bytes([block0[off], block0[off + 1], block0[off + 2], block0[off + 3]]);
            if cid >= self.sb.node_count {
                return Err(FsError::Corrupt);
            }
            let child = self.read_node(cid)?;
            if child.kind == NODE_KIND_UNUSED {
                return Err(FsError::Corrupt);
            }
            let name = child.name_bytes();
            if !is_valid_dirent_name(name) {
                return Err(FsError::Corrupt);
            }
            let blk_idx = (i as usize) / DIRENT_SLOTS_PER_BLOCK;
            let slot_idx = (i as usize) % DIRENT_SLOTS_PER_BLOCK;
            if !DirentBlock::write_slot(&mut new_blocks[blk_idx].1, slot_idx, cid, name) {
                return Err(FsError::Corrupt);
            }
            DirentBlock::set_entry_count(&mut new_blocks[blk_idx].1, (slot_idx + 1) as u32);
            keys.push(DirentDupKey {
                hash: crc32(name),
                blk_idx: blk_idx as u16,
                slot_idx: slot_idx as u8,
                name_len: name.len() as u8,
            });
        }
        let dups = count_duplicate_dirent_names(&mut keys, |b, dst| {
            dst.copy_from_slice(&*new_blocks[b as usize].1);
            Ok(())
        })?;
        if dups > 0 {
            return Err(FsError::Corrupt);
        }

        // Always commit migration via CoW so legacy block 0 is never mutated
        // in place (crash-safe and snapshot-safe).
        self.commit_dir_cow(dir_id, &dir, &exts, num_blocks as u32, child_count, &new_blocks)
    }

    fn locate_ddir_entry(&self, dir: &Node, exts: &[Extent], name: &[u8]) -> FsResult<DirentLocation> {
        let total_blocks = total_blocks_of(exts)?;
        let mut block = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
        let mut total_seen = 0u32;
        let mut cur = ExtentCursor::new(exts);
        for blk_idx in 0..total_blocks {
            let lba = cur.next_lba().ok_or(FsError::Corrupt)?;
            self.read_data_block(lba, &mut *block)?;
            let count = DirentBlock::parse_header(&block).ok_or(FsError::Corrupt)?;
            total_seen = total_seen.checked_add(count).ok_or(FsError::Corrupt)?;
            if total_seen > dir.child_count {
                return Err(FsError::Corrupt);
            }
            for s in 0..(count as usize) {
                let slot = DirentBlock::read_slot(&block, s);
                if !slot.is_valid(self.sb.node_count) {
                    return Err(FsError::Corrupt);
                }
                if slot.name_bytes() == name {
                    return Ok(DirentLocation {
                        blk_idx,
                        slot_idx: s,
                        node_id: slot.node_id,
                    });
                }
            }
        }
        if total_seen != dir.child_count {
            return Err(FsError::Corrupt);
        }
        Err(FsError::NotFound)
    }

    /// Find the last non-empty block in a non-empty `DDIR` directory.
    fn find_ddir_tail_nonempty(&self, exts: &[Extent], total_blocks: u32) -> FsResult<(u32, u32)> {
        let mut block = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
        for blk_idx in (0..total_blocks).rev() {
            let lba = extent_lba_at(exts, blk_idx)?;
            self.read_data_block(lba, &mut *block)?;
            let count = DirentBlock::parse_header(&block).ok_or(FsError::Corrupt)?;
            if count > 0 {
                return Ok((blk_idx, count));
            }
        }
        Err(FsError::Corrupt)
    }

    /// Insert a named dirent `(child_id, name)` into directory `dir_id`,
    /// growing the directory across blocks (and into `indirect_extent_block`
    /// past 8 extents) when the last block is full.
    pub(crate) fn dir_add_child(&mut self, dir_id: u32, child_id: u32, name: &[u8]) -> FsResult<()> {
        self.validate_name(name)?;
        self.ensure_ddir(dir_id)?;
        let dir = self.read_node(dir_id)?;
        if dir.kind != NODE_KIND_DIR {
            return Err(FsError::NotADir);
        }
        if dir.child_count >= DIR_MAX_CHILDREN {
            return Err(FsError::NoSpaceData);
        }
        let exts = self.load_node_extents(&dir)?;
        let total_blocks = total_blocks_of(&exts)?;
        if total_blocks == 0 {
            return Err(FsError::Corrupt);
        }
        match self.locate_ddir_entry(&dir, &exts, name) {
            Ok(_) => return Err(FsError::NameExists),
            Err(FsError::NotFound) => {}
            Err(e) => return Err(e),
        }

        let last_idx = total_blocks - 1;
        let last_lba = extent_lba_at(&exts, last_idx)?;
        let mut last_block = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
        self.read_data_block(last_lba, &mut *last_block)?;
        let last_count = DirentBlock::parse_header(&last_block).ok_or(FsError::Corrupt)?;

        if (last_count as usize) < DIRENT_SLOTS_PER_BLOCK {
            if !DirentBlock::write_slot(&mut last_block, last_count as usize, child_id, name) {
                return Err(FsError::Invalid);
            }
            DirentBlock::set_entry_count(&mut last_block, last_count + 1);
            let updates = [(last_idx, last_block)];
            self.commit_dir_updates(dir_id, &dir, &exts, total_blocks, dir.child_count + 1, &updates)
        } else {
            let mut new_block = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
            DirentBlock::init_empty(&mut new_block);
            if !DirentBlock::write_slot(&mut new_block, 0, child_id, name) {
                return Err(FsError::Invalid);
            }
            DirentBlock::set_entry_count(&mut new_block, 1);
            let updates = [(total_blocks, new_block)];
            self.commit_dir_updates(dir_id, &dir, &exts, total_blocks + 1, dir.child_count + 1, &updates)
        }
    }

    /// Remove the specific dirent matching `name` from directory `dir_id`
    /// (swapping in the tail entry to keep blocks dense and shrinking trailing
    /// empty blocks). Returns the removed dirent's `node_id`.
    pub(crate) fn dir_remove_child_by_name(&mut self, dir_id: u32, name: &[u8]) -> FsResult<u32> {
        self.ensure_ddir(dir_id)?;
        let dir = self.read_node(dir_id)?;
        if dir.kind != NODE_KIND_DIR {
            return Err(FsError::NotADir);
        }
        if dir.child_count == 0 {
            return Err(FsError::NotFound);
        }
        let exts = self.load_node_extents(&dir)?;
        let total_blocks = total_blocks_of(&exts)?;
        let loc = self.locate_ddir_entry(&dir, &exts, name)?;
        let (tail_idx, tail_count) = self.find_ddir_tail_nonempty(&exts, total_blocks)?;

        let mut set = DirBlockSet::new(2)?;
        let target_blocks: u32;
        if loc.blk_idx == tail_idx {
            if tail_count == 1 && tail_idx > 0 {
                // Removing the sole entry in the trailing block shrinks the dir.
                target_blocks = tail_idx;
            } else {
                let tail_buf = set.get_or_load(self, &exts, tail_idx)?;
                let last_slot = (tail_count - 1) as usize;
                if loc.slot_idx != last_slot {
                    let moved = DirentBlock::read_slot(tail_buf, last_slot);
                    if !DirentBlock::write_slot(tail_buf, loc.slot_idx, moved.node_id, moved.name_bytes()) {
                        return Err(FsError::Corrupt);
                    }
                }
                DirentBlock::clear_slot(tail_buf, last_slot);
                DirentBlock::set_entry_count(tail_buf, tail_count - 1);
                target_blocks = tail_idx + 1;
            }
        } else {
            let moved = {
                let tail_buf = set.get_or_load(self, &exts, tail_idx)?;
                DirentBlock::read_slot(tail_buf, (tail_count - 1) as usize)
            };
            {
                let dst_buf = set.get_or_load(self, &exts, loc.blk_idx)?;
                if !DirentBlock::write_slot(dst_buf, loc.slot_idx, moved.node_id, moved.name_bytes()) {
                    return Err(FsError::Corrupt);
                }
            }
            if tail_count == 1 {
                // Tail block is now empty and tail_idx > loc.blk_idx >= 0: shrink it.
                set.remove_block(tail_idx);
                target_blocks = tail_idx;
            } else {
                let tail_buf = set.get_or_load(self, &exts, tail_idx)?;
                DirentBlock::clear_slot(tail_buf, (tail_count - 1) as usize);
                DirentBlock::set_entry_count(tail_buf, tail_count - 1);
                target_blocks = tail_idx + 1;
            }
        }

        let updates = set.into_sorted();
        self.commit_dir_updates(dir_id, &dir, &exts, target_blocks, dir.child_count - 1, &updates)?;
        Ok(loc.node_id)
    }

    /// Rename `old_name` -> `new_name` in place inside `dir_id` when
    /// `new_name` does not currently exist in `dir_id`.
    pub(crate) fn dir_rename_entry_in_place(&mut self, dir_id: u32, old_name: &[u8], new_name: &[u8]) -> FsResult<()> {
        self.validate_name(new_name)?;
        self.ensure_ddir(dir_id)?;
        let dir = self.read_node(dir_id)?;
        let exts = self.load_node_extents(&dir)?;
        let total_blocks = total_blocks_of(&exts)?;
        let loc = self.locate_ddir_entry(&dir, &exts, old_name)?;
        let lba = extent_lba_at(&exts, loc.blk_idx)?;
        let mut blk = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
        self.read_data_block(lba, &mut *blk)?;
        if !DirentBlock::write_slot(&mut blk, loc.slot_idx, loc.node_id, new_name) {
            return Err(FsError::Invalid);
        }
        let updates = [(loc.blk_idx, blk)];
        self.commit_dir_updates(dir_id, &dir, &exts, total_blocks, dir.child_count, &updates)
    }

    /// Retarget an existing dirent `name` in `dir_id` to point at
    /// `new_node_id` without changing its name or `child_count`.
    pub(crate) fn dir_replace_entry_target(&mut self, dir_id: u32, name: &[u8], new_node_id: u32) -> FsResult<()> {
        self.ensure_ddir(dir_id)?;
        let dir = self.read_node(dir_id)?;
        let exts = self.load_node_extents(&dir)?;
        let total_blocks = total_blocks_of(&exts)?;
        let loc = self.locate_ddir_entry(&dir, &exts, name)?;
        let lba = extent_lba_at(&exts, loc.blk_idx)?;
        let mut blk = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
        self.read_data_block(lba, &mut *blk)?;
        if !DirentBlock::write_slot(&mut blk, loc.slot_idx, new_node_id, name) {
            return Err(FsError::Invalid);
        }
        let updates = [(loc.blk_idx, blk)];
        self.commit_dir_updates(dir_id, &dir, &exts, total_blocks, dir.child_count, &updates)
    }

    /// Atomically replace existing dirent `new_name` with `old_name`'s target
    /// inode AND remove `old_name` in one directory commit (same-dir rename
    /// overwriting an existing different inode).
    pub(crate) fn dir_same_dir_replace(&mut self, dir_id: u32, old_name: &[u8], new_name: &[u8]) -> FsResult<()> {
        self.ensure_ddir(dir_id)?;
        let dir = self.read_node(dir_id)?;
        let exts = self.load_node_extents(&dir)?;
        let total_blocks = total_blocks_of(&exts)?;
        let old_loc = self.locate_ddir_entry(&dir, &exts, old_name)?;
        let new_loc = self.locate_ddir_entry(&dir, &exts, new_name)?;
        let (tail_idx, tail_count) = self.find_ddir_tail_nonempty(&exts, total_blocks)?;

        let mut set = DirBlockSet::new(3)?;
        // 1. Retarget `new_name` to `old_loc.node_id`.
        {
            let new_buf = set.get_or_load(self, &exts, new_loc.blk_idx)?;
            if !DirentBlock::write_slot(new_buf, new_loc.slot_idx, old_loc.node_id, new_name) {
                return Err(FsError::Invalid);
            }
        }
        // 2. Remove `old_name` by swapping in the tail entry (note: if
        //    `new_name` itself sat at the tail, reading from `set` captures
        //    its updated `old_loc.node_id`!).
        let last_slot = (tail_count - 1) as usize;
        let target_blocks: u32;
        if old_loc.blk_idx == tail_idx && old_loc.slot_idx == last_slot {
            if tail_count == 1 && tail_idx > 0 {
                set.remove_block(tail_idx);
                target_blocks = tail_idx;
            } else {
                let tail_buf = set.get_or_load(self, &exts, tail_idx)?;
                DirentBlock::clear_slot(tail_buf, last_slot);
                DirentBlock::set_entry_count(tail_buf, tail_count - 1);
                target_blocks = tail_idx + 1;
            }
        } else {
            let moved = {
                let tail_buf = set.get_or_load(self, &exts, tail_idx)?;
                DirentBlock::read_slot(tail_buf, last_slot)
            };
            {
                let old_buf = set.get_or_load(self, &exts, old_loc.blk_idx)?;
                if !DirentBlock::write_slot(old_buf, old_loc.slot_idx, moved.node_id, moved.name_bytes()) {
                    return Err(FsError::Corrupt);
                }
            }
            if tail_count == 1 && tail_idx > 0 {
                set.remove_block(tail_idx);
                target_blocks = tail_idx;
            } else {
                let tail_buf = set.get_or_load(self, &exts, tail_idx)?;
                DirentBlock::clear_slot(tail_buf, last_slot);
                DirentBlock::set_entry_count(tail_buf, tail_count - 1);
                target_blocks = tail_idx + 1;
            }
        }

        let updates = set.into_sorted();
        self.commit_dir_updates(dir_id, &dir, &exts, target_blocks, dir.child_count - 1, &updates)
    }

    /// Commit directory block updates:
    /// - Fast path: when `target_blocks == old_total_blocks`, `updates.len() <= 2`,
    ///   and none of the modified blocks are pinned by an active snapshot, commit
    ///   the updated block(s) + dir node + dirty CRCs atomically in place via the
    ///   journal (preserving block 0's LBA when unpinned).
    /// - CoW path: otherwise (snapshot-pinned block, growth, shrink, or 3-block
    ///   same-dir replace), commit via journaled Copy-on-Write across inline +
    ///   optional indirect extents.
    fn commit_dir_updates(
        &mut self,
        dir_id: u32,
        old_dir: &Node,
        old_exts: &[Extent],
        target_blocks: u32,
        new_child_count: u32,
        updates: &[(u32, BlockBuf)],
    ) -> FsResult<()> {
        let old_total_blocks = total_blocks_of(old_exts)?;
        // A folded node (`NodeFold`) can add a node-table block to the txn:
        // data + dir node + fold blocks + CRC block 0 + one high CRC block
        // per data block must fit MAX_JOURNAL_OPS, so in place takes at most
        // 3 data-plus-fold records (the CoW path can pre-commit high CRCs).
        let fold_nodes = self.fold_nodes_for(dir_id);
        let can_in_place = target_blocks == old_total_blocks
            && updates.len() <= 2
            && !updates.is_empty()
            && updates.len() + fold_nodes <= 3;
        if can_in_place {
            let mut any_pinned = false;
            let mut phys: [(u32, &[u8; BLOCK_SIZE]); 2] = [(0, &*updates[0].1), (0, &*updates[0].1)];
            for (idx, (lb, buf)) in updates.iter().enumerate() {
                let lba = extent_lba_at(old_exts, *lb)?;
                if self.is_block_pinned_by_snapshot(lba)? {
                    any_pinned = true;
                    break;
                }
                phys[idx] = (lba, &**buf);
            }
            if !any_pinned {
                let mut new_dir = *old_dir;
                new_dir.child_count = new_child_count;
                new_dir.size_bytes = new_child_count
                    .checked_mul(DIRENT_SLOT_BYTES as u32)
                    .ok_or(FsError::Invalid)?;
                return self.commit_blocks_and_node(dir_id, &new_dir, &phys[..updates.len()]);
            }
        }
        self.commit_dir_cow(dir_id, old_dir, old_exts, target_blocks, new_child_count, updates)
    }

    /// Journaled Copy-on-Write directory commit (grow, shrink, snapshot-pinned
    /// block replacement, legacy migration, and indirect extent spillover /
    /// reclamation).
    fn commit_dir_cow(
        &mut self,
        dir_id: u32,
        old_dir: &Node,
        old_exts: &[Extent],
        target_blocks: u32,
        new_child_count: u32,
        updates: &[(u32, BlockBuf)],
    ) -> FsResult<()> {
        if target_blocks == 0 {
            return Err(FsError::Invalid);
        }
        let new_size = new_child_count
            .checked_mul(DIRENT_SLOT_BYTES as u32)
            .ok_or(FsError::Invalid)?;
        let old_total_blocks = total_blocks_of(old_exts)?;
        let old_indirect_lba = old_dir.indirect_extent_block;

        self.sync()?;

        // Check whether `updates` forms a single contiguous logical window.
        let contiguous_win: Option<(u32, u32)> = if updates.is_empty() {
            Some((0, 0))
        } else {
            let mut is_contig = true;
            for pair in updates.windows(2) {
                if pair[0].0.checked_add(1) != Some(pair[1].0) {
                    is_contig = false;
                    break;
                }
            }
            if is_contig {
                Some((updates[0].0, updates[updates.len() - 1].0 + 1))
            } else {
                None
            }
        };

        let (plan, new_indirect_lba, allocated_indirect) = {
            let pinned_buf = self.read_pinned_bitmap_opt()?;
            let pinned = pinned_buf.as_deref();

            let plan = match contiguous_win {
                Some((win_start, win_end)) => match plan_cow_extents(
                    old_exts,
                    target_blocks,
                    win_start,
                    win_end,
                    pinned,
                    &mut self.bitmap,
                    MAX_TOTAL_EXTENTS,
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        self.bitmap.mark_clean();
                        return Err(e);
                    }
                },
                None => {
                    // Non-adjacent multi-block updates (2 or 3 blocks): plan
                    // each updated logical block sequentially on the same
                    // bitmap so allocations never collide with `old_exts` or
                    // with each other.
                    let mut cur_exts: Vec<Extent> = try_vec_with_capacity(old_exts.len())?;
                    cur_exts.extend_from_slice(old_exts);
                    let mut all_alloc_runs: Vec<Extent> = Vec::new();
                    for &(lb, _) in updates {
                        let step = match plan_cow_extents(
                            &cur_exts,
                            target_blocks,
                            lb,
                            lb + 1,
                            pinned,
                            &mut self.bitmap,
                            MAX_TOTAL_EXTENTS,
                        ) {
                            Ok(p) => p,
                            Err(e) => {
                                undo_alloc_runs(&mut self.bitmap, &all_alloc_runs);
                                self.bitmap.mark_clean();
                                return Err(e);
                            }
                        };
                        if all_alloc_runs.try_reserve(step.alloc_runs.len()).is_err() {
                            undo_alloc_runs(&mut self.bitmap, &all_alloc_runs);
                            undo_alloc_runs(&mut self.bitmap, &step.alloc_runs);
                            self.bitmap.mark_clean();
                            return Err(FsError::Io);
                        }
                        all_alloc_runs.extend_from_slice(&step.alloc_runs);
                        cur_exts = step.new_extents;
                    }
                    // Free any intermediate block superseded by a later widening step.
                    let mut retained_runs: Vec<Extent> = Vec::new();
                    for r in &all_alloc_runs {
                        for k in 0..r.blocks {
                            let lba = r.block + k;
                            if extents_contain_lba(&cur_exts, lba) {
                                if try_push(&mut retained_runs, Extent { block: lba, blocks: 1 }).is_err() {
                                    undo_alloc_runs(&mut self.bitmap, &all_alloc_runs);
                                    self.bitmap.mark_clean();
                                    return Err(FsError::Io);
                                }
                            } else {
                                self.bitmap.mark_free(lba);
                            }
                        }
                    }
                    CowPlan {
                        new_extents: cur_exts,
                        alloc_runs: retained_runs,
                    }
                }
            };

            if plan.new_extents.len() <= MAX_INLINE_EXTENTS {
                (plan, 0u32, false)
            } else if old_indirect_lba != 0
                && old_exts.len() > MAX_INLINE_EXTENTS
                && plan.new_extents[MAX_INLINE_EXTENTS..] == old_exts[MAX_INLINE_EXTENTS..]
            {
                (plan, old_indirect_lba, false)
            } else if let Some(ib_lba) = self.bitmap.alloc_run_with_pinned(1, pinned) {
                (plan, ib_lba, true)
            } else {
                undo_alloc_runs(&mut self.bitmap, &plan.alloc_runs);
                self.bitmap.mark_clean();
                if let Some((win_start, win_end)) = contiguous_win {
                    let inline_plan = match plan_cow_extents(
                        old_exts,
                        target_blocks,
                        win_start,
                        win_end,
                        pinned,
                        &mut self.bitmap,
                        MAX_INLINE_EXTENTS,
                    ) {
                        Ok(p) => p,
                        Err(FsError::Io) => {
                            self.bitmap.mark_clean();
                            return Err(FsError::Io);
                        }
                        Err(_) => {
                            self.bitmap.mark_clean();
                            return Err(FsError::NoSpaceData);
                        }
                    };
                    (inline_plan, 0u32, false)
                } else {
                    return Err(FsError::NoSpaceData);
                }
            }
        };

        // Phase 2: write every newly allocated directory block (plus any new
        // indirect extent block) to disk and stage its CRC in memory.
        let new_exts = &plan.new_extents;
        let phase2: FsResult<()> = (|| {
            let mut block_buf = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
            let mut old_cur = ExtentCursor::new(old_exts);
            let mut new_cur = ExtentCursor::new(new_exts);
            for lb in 0..target_blocks {
                let new_lba = new_cur.next_lba().ok_or(FsError::Corrupt)?;
                let old_lba = if lb < old_total_blocks {
                    Some(old_cur.next_lba().ok_or(FsError::Corrupt)?)
                } else {
                    None
                };
                if old_lba == Some(new_lba) {
                    continue;
                }
                if let Some((_, updated_buf)) = updates.iter().find(|(b, _)| *b == lb) {
                    self.dev.write_block(new_lba, &**updated_buf).map_err(|_| FsError::Io)?;
                    self.crc_table.set(new_lba, crc32(&**updated_buf));
                } else {
                    let src_lba = old_lba.ok_or(FsError::Corrupt)?;
                    self.read_data_block(src_lba, &mut *block_buf)?;
                    self.dev.write_block(new_lba, &*block_buf).map_err(|_| FsError::Io)?;
                    self.crc_table.set(new_lba, crc32(&*block_buf));
                }
            }

            if allocated_indirect {
                if !IndirectExtentBlock::encode_into(&new_exts[MAX_INLINE_EXTENTS..], &mut block_buf) {
                    return Err(FsError::NoSpaceExtents);
                }
                self.dev
                    .write_block(new_indirect_lba, &*block_buf)
                    .map_err(|_| FsError::Io)?;
                self.crc_table.set(new_indirect_lba, crc32(&*block_buf));
            }
            Ok(())
        })();

        if let Err(e) = phase2 {
            undo_alloc_runs(&mut self.bitmap, &plan.alloc_runs);
            if allocated_indirect {
                self.bitmap.mark_free(new_indirect_lba);
            }
            self.bitmap.mark_clean();
            let mut crc_ok = self.rollback_crc_for_runs(&plan.alloc_runs);
            if crc_ok && allocated_indirect {
                crc_ok = self.rollback_crc_for_runs(&[Extent {
                    block: new_indirect_lba,
                    blocks: 1,
                }]);
            }
            if crc_ok {
                self.crc_table.mark_clean();
            } else if self.crc_table.reload_from_disk(self.dev).is_err() {
                // The table may still hold the rolled-back CRCs: stop
                // every later metadata write (see `Fs::meta_stale`).
                self.meta_stale = true;
            }
            return Err(e);
        }

        // Phase 3: free replaced/shrunk old directory blocks and any replaced
        // or reclaimed old indirect block in the live bitmap, then commit the
        // updated directory node + bitmap + dirty CRC blocks through the journal.
        let mut old_cur = ExtentCursor::new(old_exts);
        let mut new_cur = ExtentCursor::new(new_exts);
        for lb in 0..old_total_blocks {
            let old_lba = old_cur.next_lba().ok_or(FsError::Corrupt)?;
            let retained = if lb < target_blocks {
                new_cur.next_lba() == Some(old_lba)
            } else {
                false
            };
            if !retained {
                self.bitmap.mark_free(old_lba);
            }
        }
        if old_indirect_lba != 0 && new_indirect_lba != old_indirect_lba {
            self.bitmap.mark_free(old_indirect_lba);
        }

        let mut new_dir = *old_dir;
        let inline_n = new_exts.len().min(MAX_INLINE_EXTENTS);
        new_dir.extents = [Extent::default(); MAX_INLINE_EXTENTS];
        new_dir.extents[..inline_n].copy_from_slice(&new_exts[..inline_n]);
        new_dir.extent_count = inline_n as u32;
        new_dir.indirect_extent_block = new_indirect_lba;
        new_dir.child_count = new_child_count;
        new_dir.size_bytes = new_size;

        self.commit_node_and_bitmap(dir_id, &new_dir)
    }

    /// Create a node of `kind` named `name` in `parent_id`. `symlink_target`
    /// (symlinks only, already length-checked by the caller) is written into
    /// the node's first block and its size set BEFORE the node and the dirent
    /// are committed, so a failure at any step never leaves a published,
    /// empty symlink. Publish order: data block, node, dirent: a crash
    /// between steps leaves at worst an unreferenced node (leak), never a
    /// name pointing at an unfinished node. `mode` (files and directories
    /// only) is stored in the node before it is published, so the node
    /// never appears with another mode; `None` leaves the kind's default.
    pub(crate) fn create_child(
        &mut self,
        parent_id: u32,
        name: &[u8],
        kind: u32,
        symlink_target: &[u8],
        mode: Option<u32>,
    ) -> FsResult<u32> {
        if self.dev.is_read_only() {
            return Err(FsError::ReadOnly);
        }
        self.validate_name(name)?;
        // A symlink needs a target that fits its one block; any other kind
        // takes none (a non-empty target there is a caller bug).
        let target_ok = if kind == NODE_KIND_SYMLINK {
            !symlink_target.is_empty() && symlink_target.len() <= SYMLINK_TARGET_MAX as usize
        } else {
            symlink_target.is_empty()
        };
        if !target_ok || (mode.is_some() && kind == NODE_KIND_SYMLINK) {
            return Err(FsError::Invalid);
        }
        let parent = self.read_node(parent_id)?;
        if parent.kind != NODE_KIND_DIR {
            return Err(FsError::NotADir);
        }
        match self.find_in_dir(&parent, name) {
            Ok(_) => return Err(FsError::NameExists),
            Err(FsError::NotFound) => {}
            Err(e) => return Err(e),
        }
        let new_id = self.alloc_node()?;
        let mut node = Node::unused();
        node.kind = kind;
        node.parent_id = parent_id;
        node.link_count = 1;
        node.set_name(name);
        if let Some(m) = mode {
            node.set_mode(m);
        }
        // Allocate one initial block — files (write_at grows as needed),
        // dirs (initialized as an empty DDIR block, grows across extents),
        // symlinks (target stored in this block).
        let lba = self.alloc_run(1)?;
        let initial_block = if kind == NODE_KIND_DIR || kind == NODE_KIND_SYMLINK {
            let Ok(mut blk) = BlockBuf::new_zeroed() else {
                let _ = self.free_run(lba, 1);
                return Err(FsError::Io);
            };
            if kind == NODE_KIND_DIR {
                DirentBlock::init_empty(&mut blk);
            } else {
                blk[..symlink_target.len()].copy_from_slice(symlink_target);
                node.size_bytes = symlink_target.len() as u32;
            }
            Some(blk)
        } else {
            None
        };
        if let Some(blk) = initial_block {
            if let Err(e) = self.write_data_block(lba, &*blk) {
                let _ = self.free_run(lba, 1);
                return Err(e);
            }
        }
        node.extents[0] = Extent { block: lba, blocks: 1 };
        node.extent_count = 1;
        if let Err(e) = self.write_node(new_id, &node) {
            // `write_node` can fail after its txn committed, and it does not
            // replay: the node may still land (now or on the next mount's
            // replay) owning `lba`. Free the block only when the journal is
            // settled and the node is known unused; otherwise keep it (an
            // orphan node or a leaked block at worst, never a node owning a
            // free block that a later allocation hands out again).
            let node_unused = !self.journal_txn_may_be_pending()
                && matches!(self.read_node_raw(new_id), Ok(n) if n.kind == NODE_KIND_UNUSED);
            if node_unused {
                let _ = self.free_run(lba, 1);
            }
            return Err(e);
        }
        if let Err(e) = self.dir_add_child(parent_id, new_id, name) {
            // Roll back only when the name is known absent: the dirent txn
            // can fail after it committed (see `settled_dirent_target`),
            // and freeing the node under a name that exists (or appears on
            // replay) would publish a dangling dirent. Unknown keeps the
            // node and its block (a leak at worst). The node is cleared
            // first and its block freed only once that write succeeded: a
            // failed clear may still land later, so the node keeps its block.
            if self.settled_dirent_target(parent_id, name) == Some(None)
                && self.write_node(new_id, &Node::unused()).is_ok()
            {
                let _ = self.free_run(lba, 1);
            }
            return Err(e);
        }
        Ok(new_id)
    }
}
