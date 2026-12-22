// DuetFS open-filesystem state.
//
// `Fs<'d, D>` borrows a block device and caches the superblock,
// the validated on-disk `DiskLayout`, the free-block bitmap, and the
// per-block CRC table. v3 added the CRC table; data-block writes go
// through write_data_block so the CRC entry is updated in lockstep.
//
// Block buffers are on the stack; the only heap allocation is the
// CRC table (<= 32 × 4 KiB), allocated fallibly in `Fs::open`.

use alloc::vec::Vec;

use crate::alloc_bitmap::BitmapAllocator;
use crate::block_dev::{run_lbas, BlockBuf, BlockDevice};
use crate::crc32::crc32;
use crate::crc_table::{CrcTable, CrcTableError};
use crate::format::{
    is_valid_dirent_name, DiskLayout, Extent, IndirectExtentBlock, Node, Superblock, BITMAP_LBA, BLOCK_SIZE,
    CRC_ENTRIES_PER_BLOCK, CRC_TABLE_LBA, DIRENT_SLOTS_PER_BLOCK, DIRENT_SLOT_BYTES, DIR_MAX_CHILDREN,
    DUETOS_OWNER_GUID, INVALID_NODE_ID, LEGACY_DIR_MAX_CHILDREN, MAGIC, MAX_CRC_TABLE_BLOCKS, MAX_INLINE_EXTENTS,
    MAX_JOURNAL_OPS, NAME_MAX, NODES_PER_BLOCK, NODE_KIND_DIR, NODE_KIND_FILE, NODE_KIND_SYMLINK, NODE_KIND_UNUSED,
    NODE_SIZE, NODE_TABLE_BLOCKS, OWNER_GUID_BYTES, ROOT_NODE_ID, SNAPSHOT_PRESENT_NO, SNAPSHOT_PRESENT_YES,
    SNAPSHOT_RESTORING, SUPERBLOCK_LBA, SYMLINK_TARGET_MAX, VERSION,
};
use crate::journal;
use crate::mount_cache::Mount;

// Invariant relied upon by `commit_node_and_bitmap`: BITMAP_LBA and every
// node-table block always fall inside CRC-table block 0 (LBAs 0..1023),
// leaving all higher CRC-table blocks strictly for data LBAs >= 1024.
const _: () = assert!(BITMAP_LBA < CRC_ENTRIES_PER_BLOCK);
const _: () = assert!(CRC_TABLE_LBA + MAX_CRC_TABLE_BLOCKS + NODE_TABLE_BLOCKS <= CRC_ENTRIES_PER_BLOCK);
const _: () = assert!(MAX_JOURNAL_OPS >= 4);

#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug))]
pub enum FsError {
    Io,
    NotFound,
    NotADir,
    NotAFile,
    NameTooLong,
    NameExists,
    DirNotEmpty,
    NoSpaceData,
    NoSpaceNodes,
    NoSpaceExtents,
    Invalid,
    ReadOnly,
    Corrupt,
    NotASymlink,
    #[allow(dead_code)] // reserved for cross-volume link rejection (future slice)
    XdevLink,
    /// A symbolic-link chain exceeded MAX_SYMLINK_HOPS or the
    /// rewritten path exceeded the scratch buffer. Surfaced from
    /// lookup_path-style resolvers that follow symlinks.
    SymlinkLoop,
}

pub type FsResult<T> = Result<T, FsError>;

pub(crate) fn crc_table_err(e: CrcTableError) -> FsError {
    match e {
        CrcTableError::Invalid => FsError::Corrupt,
        CrcTableError::NoMemory | CrcTableError::Io => FsError::Io,
    }
}

/// Read the superblock at LBA 0 and validate identity (magic,
/// version, block size, owner GUID), size (`total_blocks` fits the
/// device), every layout field against
/// `DiskLayout::for_total_blocks(sb.total_blocks)`, and finally the
/// superblock CRC. Shared by `Fs::open` and the FFI helpers that
/// touch the journal without mounting, so no caller can operate on a
/// superblock whose regions alias one another.
pub(crate) fn read_validated_superblock<D: BlockDevice + ?Sized>(dev: &D) -> FsResult<(Superblock, DiskLayout)> {
    let mut block = [0u8; BLOCK_SIZE];
    dev.read_block(SUPERBLOCK_LBA, &mut block).map_err(|_| FsError::Io)?;
    let sb = read_superblock(&block);
    let layout = validate_superblock_layout(&sb, dev.block_count()).ok_or(FsError::Invalid)?;
    if sb.sb_crc32 != compute_sb_crc(&sb) {
        return Err(FsError::Corrupt);
    }
    Ok((sb, layout))
}

/// Identity + layout validation (no CRC). Returns the layout the
/// superblock must describe, or `None` when any field disagrees.
pub(crate) fn validate_superblock_layout(sb: &Superblock, device_blocks: u32) -> Option<DiskLayout> {
    if sb.magic != MAGIC
        || sb.version != VERSION
        || sb.block_size as usize != BLOCK_SIZE
        || sb.root_node != ROOT_NODE_ID
        || sb.total_blocks > device_blocks
        || sb.owner_guid != DUETOS_OWNER_GUID
        || !matches!(
            sb.snapshot_present,
            SNAPSHOT_PRESENT_NO | SNAPSHOT_PRESENT_YES | SNAPSHOT_RESTORING
        )
    {
        return None;
    }
    DiskLayout::from_superblock(sb)
}

pub struct Fs<'d, D: BlockDevice + ?Sized + 'd> {
    pub(crate) dev: &'d mut D,
    pub(crate) sb: Superblock,
    /// Region layout recomputed from `sb.total_blocks` and verified
    /// field-for-field against `sb` in `open`. Every LBA-range
    /// decision (journal, snapshot, CRC table, data region) reads
    /// from here, never from compile-time constants.
    pub(crate) layout: DiskLayout,
    pub(crate) bitmap: BitmapAllocator,
    pub(crate) crc_table: CrcTable,
    /// Next txn id to issue when wrapping a metadata write through
    /// `journal::apply`. Persisted only implicitly — on mount the
    /// replay path picks `last_committed_txn + 1` from the on-disk
    /// descriptor; an empty journal seeds it to 1. Wraparound is
    /// not a correctness concern (txn ids are advisory; the state
    /// machine runs off the descriptor's `state` field), so a
    /// saturating increment is fine.
    pub(crate) next_txn_id: u32,
    /// Set when re-syncing with the disk after a failed commit itself
    /// fails (`resync_after_failed_commit`): the replay of a committed txn
    /// failed, or reloading `bitmap` / `crc_table` failed. The in-memory
    /// copies may then hold the failed txn's uncommitted frees and CRCs
    /// (or a half-applied txn's state), and any later write of them (a
    /// bitmap or CRC-table flush, or a txn carrying those blocks) would
    /// persist state that never committed. Every metadata write refuses
    /// with Io while it is set (`refuse_if_meta_stale`); the next mount
    /// reloads from disk (state with this set is never kept between calls).
    pub(crate) meta_stale: bool,
    /// Set when the on-disk allocation bitmap failed its stored CRC entry
    /// (possible only via `Fs::open_for_fsck`; normal `Fs::open` rejects it).
    /// Blocks all allocations, frees, and journaled bitmap commits until
    /// `fsck(repair=true)` replaces the bitmap and rebuilds CRCs.
    pub(crate) bitmap_corrupt: bool,
    /// Node records that ride in the journal txn of the next directory
    /// commit of `NodeFold::host_dir` (triage B6). Armed only by
    /// `Fs::dir_update_with_fold` for the span of one directory update and
    /// taken by the first commit of that directory's node, so it reaches
    /// the disk in exactly that txn or not at all.
    pub(crate) fold: Option<NodeFold>,
}

/// At most this many nodes ride in one directory commit (see `NodeFold`).
pub(crate) const MAX_FOLD_NODES: usize = 2;

/// Up to `MAX_FOLD_NODES` node records written in the same journal txn as a
/// directory update of `host_dir` (triage B6). `link`, `unlink` and
/// `rename` change a dirent and a separate inode; carrying the inode in the
/// dirent's txn makes each such pair commit (or replay) together, so every
/// commit boundary keeps `link_count` equal to the dirents naming the node.
/// The records live on the heap (fallible reserve) so `Fs` stays small on
/// the kernel stack; a fold never outlives one `Fs` call.
pub(crate) struct NodeFold {
    pub(crate) host_dir: u32,
    nodes: Vec<(u32, Node)>,
}

impl NodeFold {
    /// A fold of `records` (1..=MAX_FOLD_NODES of them) for `host_dir`.
    /// Io when the record buffer cannot be allocated, Invalid for a count
    /// outside that range.
    pub(crate) fn new(host_dir: u32, records: &[(u32, Node)]) -> FsResult<Self> {
        if records.is_empty() || records.len() > MAX_FOLD_NODES {
            return Err(FsError::Invalid);
        }
        let mut nodes = Vec::new();
        nodes.try_reserve_exact(records.len()).map_err(|_| FsError::Io)?;
        nodes.extend_from_slice(records);
        Ok(Self { host_dir, nodes })
    }

    pub(crate) fn nodes(&self) -> &[(u32, Node)] {
        &self.nodes
    }
}

/// Node-table blocks a fold adds to a txn besides the host directory's own
/// node block (at most one per folded node).
struct FoldBlocks {
    lbas: [u32; MAX_FOLD_NODES],
    bufs: [Option<BlockBuf>; MAX_FOLD_NODES],
    count: usize,
}

pub(crate) fn extent_is_valid(extent: Extent, data_lba: u32, total_blocks: u32) -> bool {
    extent.blocks != 0
        && extent.block >= data_lba
        && extent
            .block
            .checked_add(extent.blocks)
            .is_some_and(|end| end <= total_blocks)
}

fn extent_covers_lba(extent: Extent, lba: u32) -> bool {
    lba >= extent.block && lba < extent.block.saturating_add(extent.blocks)
}

fn extents_overlap(a: Extent, b: Extent) -> bool {
    let a_end = a.block.saturating_add(a.blocks);
    let b_end = b.block.saturating_add(b.blocks);
    a.block < b_end && b.block < a_end
}

fn node_semantics_are_valid(
    id: u32,
    node: &Node,
    root_node: u32,
    node_count: u32,
    data_lba: u32,
    total_blocks: u32,
) -> bool {
    if node.extent_count as usize > MAX_INLINE_EXTENTS
        || node.child_count > DIR_MAX_CHILDREN
        || node.name_len as usize > NAME_MAX
    {
        return false;
    }

    if node.kind == NODE_KIND_UNUSED {
        return id != root_node
            && node.size_bytes == 0
            && node.extent_count == 0
            && node.child_count == 0
            && node.name_len == 0
            && node.link_count == 0
            && (node.parent_id == 0 || node.parent_id == INVALID_NODE_ID)
            && node
                .extents
                .iter()
                .all(|extent| extent.block == 0 && extent.blocks == 0)
            && node.xattr_extent.block == 0
            && node.xattr_extent.blocks == 0
            && node.indirect_extent_block == 0
            && node.mode_word == 0;
    }

    if !matches!(node.kind, NODE_KIND_FILE | NODE_KIND_DIR | NODE_KIND_SYMLINK)
        || node.parent_id >= node_count
        || node.link_count == 0
        || (id == root_node && node.kind != NODE_KIND_DIR)
        || (id != root_node && node.name_len == 0)
        || (node.kind != NODE_KIND_DIR && node.child_count != 0)
        || (!matches!(node.kind, NODE_KIND_FILE | NODE_KIND_DIR) && node.indirect_extent_block != 0)
        || !node.mode_word_is_valid()
    {
        return false;
    }

    let name = &node.name[..node.name_len as usize];
    if name.iter().any(|byte| *byte == 0 || *byte == b'/' || *byte == b':') {
        return false;
    }

    let xattr_lba = if node.xattr_extent.blocks == 0 {
        if node.xattr_extent.block != 0 {
            return false;
        }
        None
    } else if node.xattr_extent.blocks == 1 && extent_is_valid(node.xattr_extent, data_lba, total_blocks) {
        Some(node.xattr_extent.block)
    } else {
        return false;
    };

    if node.indirect_extent_block != 0
        && (node.extent_count as usize != MAX_INLINE_EXTENTS
            || node.indirect_extent_block < data_lba
            || node.indirect_extent_block >= total_blocks
            || xattr_lba == Some(node.indirect_extent_block))
    {
        return false;
    }

    let inline_n = node.extent_count as usize;
    let mut total_inline_blocks = 0u64;
    let mut capacity_bytes = 0u64;
    for i in 0..inline_n {
        let extent = node.extents[i];
        if !extent_is_valid(extent, data_lba, total_blocks) {
            return false;
        }
        if node.indirect_extent_block != 0 && extent_covers_lba(extent, node.indirect_extent_block) {
            return false;
        }
        if xattr_lba.is_some_and(|xl| extent_covers_lba(extent, xl)) {
            return false;
        }
        for prev in &node.extents[..i] {
            if extents_overlap(*prev, extent) {
                return false;
            }
        }
        total_inline_blocks = match total_inline_blocks.checked_add(extent.blocks as u64) {
            Some(blocks) => blocks,
            None => return false,
        };
        capacity_bytes = match capacity_bytes.checked_add((extent.blocks as u64) * (BLOCK_SIZE as u64)) {
            Some(capacity) => capacity,
            None => return false,
        };
    }

    if node.indirect_extent_block == 0 && (node.size_bytes as u64) > capacity_bytes {
        return false;
    }

    if node.kind == NODE_KIND_DIR {
        if node.extent_count == 0 {
            return false;
        }
        let ddir_size = node.child_count.checked_mul(DIRENT_SLOT_BYTES as u32);
        let legacy_size = node.child_count.checked_mul(core::mem::size_of::<u32>() as u32);
        let single_block = node.extent_count == 1 && node.extents[0].blocks == 1 && node.indirect_extent_block == 0;
        if single_block {
            let valid_ddir = node.child_count <= DIRENT_SLOTS_PER_BLOCK as u32 && ddir_size == Some(node.size_bytes);
            let valid_legacy = node.child_count <= LEGACY_DIR_MAX_CHILDREN && legacy_size == Some(node.size_bytes);
            if !valid_ddir && !valid_legacy {
                return false;
            }
        } else {
            if ddir_size != Some(node.size_bytes) {
                return false;
            }
            if node.indirect_extent_block == 0
                && (node.child_count as u64) > total_inline_blocks.saturating_mul(DIRENT_SLOTS_PER_BLOCK as u64)
            {
                return false;
            }
        }
    }
    if node.kind == NODE_KIND_SYMLINK && node.size_bytes > SYMLINK_TARGET_MAX {
        return false;
    }

    true
}

// Test-only: `Fs::open` calls made on this thread. Every FFI entry point
// opens the volume once (superblock, journal check, bitmap and CRC table), so
// mode_tests counts opens to pin what one stat costs.
#[cfg(test)]
std::thread_local! {
    pub(crate) static FS_OPENS: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };
}

impl<'d, D: BlockDevice + ?Sized> Fs<'d, D> {
    pub fn open(dev: &'d mut D) -> FsResult<Self> {
        Self::open_inner(dev, false)
    }

    pub(crate) fn open_for_fsck(dev: &'d mut D) -> FsResult<Self> {
        Self::open_inner(dev, true)
    }

    fn open_inner(dev: &'d mut D, allow_corrupt_bitmap: bool) -> FsResult<Self> {
        #[cfg(test)]
        FS_OPENS.with(|n| n.set(n.get() + 1));
        let (mut sb, mut layout) = read_validated_superblock(&*dev)?;
        // Finish any interrupted snapshot restore before reading journal,
        // bitmap, or CRC table so mixed-epoch metadata is never mounted.
        if sb.snapshot_present == SNAPSHOT_RESTORING {
            if dev.is_read_only() {
                return Err(FsError::Corrupt);
            }
            crate::snapshot::restore(dev)?;
            let refreshed = read_validated_superblock(&*dev)?;
            sb = refreshed.0;
            layout = refreshed.1;
            if sb.snapshot_present == SNAPSHOT_RESTORING {
                return Err(FsError::Corrupt);
            }
        }
        // Legacy oversized single-CRC-block images (see
        // DiskLayout::from_superblock) mount at their effective span:
        // every in-memory bound (bitmap, extents, fsck sweeps, data
        // reads) uses the layout's total_blocks. A later fsck repair
        // persists that span; the blocks past it were never allocatable.
        sb.total_blocks = layout.total_blocks;
        // Replay any committed-but-unfinished journal txn. Must run
        // BEFORE we load the bitmap / crc_table so a torn write to
        // either of those structures gets rolled forward first. A
        // read-only device cannot be replayed (it refuses writes), so
        // mount it only when any committed txn is already visible at
        // its targets: applied-but-not-cleared, or presented by a
        // journal::ReplayView overlay (the FFI wraps every device in
        // one). Otherwise the volume would read half-updated: refuse.
        let next_txn_id = if dev.is_read_only() {
            if !journal::committed_txn_visible(&*dev, &layout)? {
                return Err(FsError::Corrupt);
            }
            1
        } else {
            journal::replay(dev, &layout)?
        };
        let bitmap = BitmapAllocator::load(dev, sb.total_blocks).map_err(|_| FsError::Io)?;
        let crc_table = CrcTable::load(dev, layout.crc_table_blocks).map_err(crc_table_err)?;
        let bitmap_corrupt = crc_table.get(BITMAP_LBA) != Some(crc32(bitmap.as_bytes()));
        if bitmap_corrupt && !allow_corrupt_bitmap {
            return Err(FsError::Corrupt);
        }
        Ok(Self {
            dev,
            sb,
            layout,
            bitmap,
            crc_table,
            next_txn_id,
            meta_stale: false,
            bitmap_corrupt,
            fold: None,
        })
    }

    /// Mount from state an earlier `Fs` on this medium left (mount_cache.rs)
    /// instead of reading it again.
    pub(crate) fn resume(dev: &'d mut D, mount: Mount) -> Self {
        Self {
            dev,
            sb: mount.sb,
            layout: mount.layout,
            bitmap: mount.bitmap,
            crc_table: mount.crc_table,
            next_txn_id: mount.next_txn_id,
            meta_stale: false,
            bitmap_corrupt: false,
            fold: None,
        }
    }

    /// True when the in-memory metadata is what the device holds, as far as
    /// memory can tell: nothing dirty, stale or armed, and the bitmap is the
    /// one its committed CRC describes (an allocation that was refused
    /// halfway and marked clean would differ).
    pub(crate) fn matches_device(&self) -> bool {
        !self.meta_stale
            && !self.bitmap_corrupt
            && self.fold.is_none()
            && self.crc_table.dirty_count() == 0
            && self.crc_table.get(BITMAP_LBA) == Some(crc32(self.bitmap.as_bytes()))
    }

    /// Number of nodes armed to ride in directory `dir_id`'s next commit.
    pub(crate) fn fold_nodes_for(&self, dir_id: u32) -> usize {
        match &self.fold {
            Some(f) if f.host_dir == dir_id => f.nodes.len(),
            _ => 0,
        }
    }

    /// Take the fold armed for directory `dir_id`'s commit (if any). Taken,
    /// not peeked, so it rides in exactly one txn: a commit that fails drops
    /// it too (its nodes reach the disk only if that txn committed, and then
    /// together with the dirent, through apply or replay).
    fn take_fold_for(&mut self, dir_id: u32) -> Option<NodeFold> {
        match &self.fold {
            Some(f) if f.host_dir == dir_id => self.fold.take(),
            _ => None,
        }
    }

    /// Patch `fold`'s node records into the host directory's node-table
    /// block (`host_block` at `host_lba`) or into separately read node-table
    /// blocks, returned for the caller's txn. Refuses (Invalid) a record for
    /// the host itself, a duplicate id, an out-of-range id, or a node that
    /// fails validation, before anything is staged.
    fn stage_fold(
        &self,
        fold: Option<&NodeFold>,
        host_id: u32,
        host_lba: u32,
        host_block: &mut [u8; BLOCK_SIZE],
    ) -> FsResult<FoldBlocks> {
        let mut out = FoldBlocks {
            lbas: [0; MAX_FOLD_NODES],
            bufs: core::array::from_fn(|_| None),
            count: 0,
        };
        let Some(fold) = fold else {
            return Ok(out);
        };
        let nodes = fold.nodes();
        for (i, &(id, node)) in nodes.iter().enumerate() {
            if id == host_id || id >= self.sb.node_count || nodes[..i].iter().any(|&(prev, _)| prev == id) {
                return Err(FsError::Invalid);
            }
            if !node_semantics_are_valid(
                id,
                &node,
                self.sb.root_node,
                self.sb.node_count,
                self.sb.data_lba,
                self.sb.total_blocks,
            ) {
                return Err(FsError::Invalid);
            }
        }
        for (id, node) in nodes {
            let id = *id;
            let lba = self.sb.node_table_lba + id / (NODES_PER_BLOCK as u32);
            let off = (id as usize % NODES_PER_BLOCK) * NODE_SIZE;
            let bytes = unsafe { core::slice::from_raw_parts((node as *const Node) as *const u8, NODE_SIZE) };
            if lba == host_lba {
                host_block[off..off + NODE_SIZE].copy_from_slice(bytes);
                continue;
            }
            let slot = match out.lbas[..out.count].iter().position(|&l| l == lba) {
                Some(k) => k,
                None => {
                    let mut buf = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
                    self.dev.read_block(lba, &mut *buf).map_err(|_| FsError::Io)?;
                    self.verify_node_block_crc(lba, &buf)?;
                    let k = out.count;
                    out.lbas[k] = lba;
                    out.bufs[k] = Some(buf);
                    out.count += 1;
                    k
                }
            };
            if let Some(buf) = out.bufs[slot].as_mut() {
                buf[off..off + NODE_SIZE].copy_from_slice(bytes);
            }
        }
        Ok(out)
    }

    /// Io while `meta_stale` is set. Called first by every path that
    /// persists the in-memory bitmap or CRC table.
    pub(crate) fn refuse_if_meta_stale(&self) -> FsResult<()> {
        if self.meta_stale {
            return Err(FsError::Io);
        }
        Ok(())
    }

    pub(crate) fn refuse_if_bitmap_corrupt(&self) -> FsResult<()> {
        if self.bitmap_corrupt {
            return Err(FsError::Corrupt);
        }
        Ok(())
    }

    pub(crate) fn verify_node_block_crc(&self, lba: u32, block: &[u8; BLOCK_SIZE]) -> FsResult<()> {
        if self.crc_table.get(lba) != Some(crc32(block)) {
            self.dev.check_failed();
            return Err(FsError::Corrupt);
        }
        Ok(())
    }

    /// Re-sync the in-memory metadata with the disk after a failed commit:
    /// replay any committed-but-unapplied txn first (so the reload sees the
    /// post-commit state, not a half-applied one), then reload the CRC
    /// table and, with `reload_bitmap`, the bitmap. A failed replay or
    /// reload sets `meta_stale`.
    pub(crate) fn resync_after_failed_commit(&mut self, reload_bitmap: bool) {
        if !self.dev.is_read_only() {
            match journal::replay(self.dev, &self.layout) {
                Ok(next) => self.next_txn_id = next,
                Err(_) => self.meta_stale = true,
            }
        }
        if reload_bitmap {
            match BitmapAllocator::load(self.dev, self.sb.total_blocks) {
                Ok(reloaded) => self.bitmap = reloaded,
                Err(_) => self.meta_stale = true,
            }
        }
        if self.crc_table.reload_from_disk(self.dev).is_err() {
            self.meta_stale = true;
        } else if reload_bitmap && !self.meta_stale {
            self.bitmap_corrupt = self.crc_table.get(BITMAP_LBA) != Some(crc32(self.bitmap.as_bytes()));
        }
    }

    #[allow(dead_code)]
    pub fn superblock(&self) -> &Superblock {
        &self.sb
    }

    #[allow(dead_code)]
    pub fn layout(&self) -> &DiskLayout {
        &self.layout
    }

    #[allow(dead_code)]
    pub fn free_blocks(&self) -> u32 {
        self.bitmap.free_count()
    }

    #[allow(dead_code)]
    pub fn sync(&mut self) -> FsResult<()> {
        self.refuse_if_meta_stale()?;
        self.refuse_if_bitmap_corrupt()?;
        self.bitmap.flush(self.dev).map_err(|_| FsError::Io)?;
        self.crc_table.flush(self.dev).map_err(|_| FsError::Io)?;
        self.dev.flush().map_err(|_| FsError::Io)?;
        Ok(())
    }

    // -------- Node table I/O --------

    pub(crate) fn read_node_raw(&self, id: u32) -> FsResult<Node> {
        if id >= self.sb.node_count {
            return Err(FsError::NotFound);
        }
        let lba = self.sb.node_table_lba + id / (NODES_PER_BLOCK as u32);
        let off = (id as usize % NODES_PER_BLOCK) * NODE_SIZE;
        let mut block = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
        self.dev.read_block(lba, &mut *block).map_err(|_| FsError::Io)?;
        let mut node = Node::unused();
        unsafe { core::slice::from_raw_parts_mut((&mut node) as *mut Node as *mut u8, NODE_SIZE) }
            .copy_from_slice(&block[off..off + NODE_SIZE]);
        Ok(node)
    }

    pub(crate) fn read_node(&self, id: u32) -> FsResult<Node> {
        // After a failed resync `self.crc_table` may still hold uncommitted
        // CRCs, so fail with Io instead of misreporting Corrupt.
        self.refuse_if_meta_stale()?;
        if id >= self.sb.node_count {
            return Err(FsError::NotFound);
        }
        let lba = self.sb.node_table_lba + id / (NODES_PER_BLOCK as u32);
        let off = (id as usize % NODES_PER_BLOCK) * NODE_SIZE;
        let mut block = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
        self.dev.read_block(lba, &mut *block).map_err(|_| FsError::Io)?;
        self.verify_node_block_crc(lba, &block)?;
        let mut node = Node::unused();
        unsafe { core::slice::from_raw_parts_mut((&mut node) as *mut Node as *mut u8, NODE_SIZE) }
            .copy_from_slice(&block[off..off + NODE_SIZE]);
        if !node_semantics_are_valid(
            id,
            &node,
            self.sb.root_node,
            self.sb.node_count,
            self.sb.data_lba,
            self.sb.total_blocks,
        ) {
            return Err(FsError::Corrupt);
        }
        Ok(node)
    }

    pub(crate) fn write_node(&mut self, id: u32, node: &Node) -> FsResult<()> {
        self.refuse_if_meta_stale()?;
        if id >= self.sb.node_count {
            return Err(FsError::Invalid);
        }
        if !node_semantics_are_valid(
            id,
            node,
            self.sb.root_node,
            self.sb.node_count,
            self.sb.data_lba,
            self.sb.total_blocks,
        ) {
            return Err(FsError::Invalid);
        }
        let lba = self.sb.node_table_lba + id / (NODES_PER_BLOCK as u32);
        let off = (id as usize % NODES_PER_BLOCK) * NODE_SIZE;
        let mut block = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
        self.dev.read_block(lba, &mut *block).map_err(|_| FsError::Io)?;
        self.verify_node_block_crc(lba, &block)?;
        block[off..off + NODE_SIZE]
            .copy_from_slice(unsafe { core::slice::from_raw_parts((node as *const Node) as *const u8, NODE_SIZE) });
        // Atomic via the journal: the node-table block + the matching
        // CRC-table block move together. Without this, a torn write
        // between the two leaves the on-disk node valid but its CRC
        // entry stale (or vice versa) — fsck would flag it as
        // corruption when the FS is actually self-consistent.
        //
        // Every other CRC mutator flushes before returning, so the
        // table is normally clean here; flush any leftover dirty
        // blocks first (same non-journaled semantics they already had)
        // so this txn carries exactly the node block + the single CRC
        // block that covers it (node-table LBAs always sit in CRC
        // block 0), well inside MAX_JOURNAL_OPS.
        self.crc_table.flush(self.dev).map_err(|_| FsError::Io)?;
        let crc = crc32(&*block);
        self.crc_table.set(lba, crc);
        let txn_id = self.next_txn_id;
        self.next_txn_id = txn_id.saturating_add(1).max(1);
        let empty: &[u8] = &[];
        let mut ops: [(u32, &[u8]); MAX_JOURNAL_OPS] = [(0, empty); MAX_JOURNAL_OPS];
        ops[0] = (lba, &*block);
        // `None` = more dirty CRC blocks than journal slots: refuse
        // rather than drop a dirty block or overrun the journal.
        let crc_ops = self
            .crc_table
            .materialise_dirty(&mut ops[1..])
            .ok_or(FsError::Invalid)?;
        if let Err(e) = journal::apply(self.dev, &self.layout, txn_id, &ops[..1 + crc_ops]) {
            // Same recovery as the other commit paths: finish a txn that
            // committed before the failure, and drop the CRC staged above
            // (a later flush would otherwise persist a CRC for a node block
            // that never changed).
            self.resync_after_failed_commit(false);
            return Err(e);
        }
        self.crc_table.mark_clean();
        Ok(())
    }

    /// Atomically commit an updated node block, the in-memory live bitmap, and
    /// all dirty CRC-table blocks through the journal (strictly respecting
    /// `MAX_JOURNAL_OPS = 7`).
    ///
    /// Used by Copy-on-Write file and directory updates after new data blocks
    /// have already been written to unreferenced LBAs and their CRCs staged in
    /// `self.crc_table`, and after replaced old LBAs have been freed in
    /// `self.bitmap`.
    ///
    /// If a large write dirtied more high CRC-table blocks (`idx >= 1`, data
    /// LBAs >= 1024) than fit alongside `(node_block, bitmap_block, crc_block_0)`
    /// in a single 7-op journal transaction, the overflow high CRC blocks are
    /// pre-committed in journaled batches of up to `MAX_JOURNAL_OPS` first.
    /// Because those blocks only gained entries for newly allocated,
    /// not-yet-referenced LBAs (never touching `BITMAP_LBA`, node-table LBAs,
    /// or any live block's CRC), a power loss before the final commit still
    /// leaves the pre-write filesystem 100% consistent and `fsck`-clean.
    ///
    /// A `NodeFold` armed for `id` rides in the final txn (its node-table
    /// blocks take final slots, so fewer high CRC blocks stay in it).
    pub(crate) fn commit_node_and_bitmap(&mut self, id: u32, node: &Node) -> FsResult<()> {
        let fold = self.take_fold_for(id);
        self.refuse_if_meta_stale()?;
        self.refuse_if_bitmap_corrupt()?;
        let res = self.commit_node_and_bitmap_inner(id, node, fold.as_ref());
        if res.is_err() {
            // Reload the on-disk bitmap and CRC table (after replaying a
            // committed txn) so a failed commit never leaves live `Fs` with
            // uncommitted bitmap frees or dirty CRC entries that a later
            // mutation could act on or flush. If that fails, `meta_stale`
            // stops every later metadata write.
            self.resync_after_failed_commit(true);
        }
        res
    }

    fn commit_node_and_bitmap_inner(&mut self, id: u32, node: &Node, fold: Option<&NodeFold>) -> FsResult<()> {
        if id >= self.sb.node_count {
            return Err(FsError::Invalid);
        }
        if !node_semantics_are_valid(
            id,
            node,
            self.sb.root_node,
            self.sb.node_count,
            self.sb.data_lba,
            self.sb.total_blocks,
        ) {
            return Err(FsError::Invalid);
        }
        let node_lba = self.sb.node_table_lba + id / (NODES_PER_BLOCK as u32);
        let off = (id as usize % NODES_PER_BLOCK) * NODE_SIZE;
        let mut node_block = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
        self.dev
            .read_block(node_lba, &mut *node_block)
            .map_err(|_| FsError::Io)?;
        self.verify_node_block_crc(node_lba, &node_block)?;
        node_block[off..off + NODE_SIZE]
            .copy_from_slice(unsafe { core::slice::from_raw_parts((node as *const Node) as *const u8, NODE_SIZE) });
        let fold_blocks = self.stage_fold(fold, id, node_lba, &mut node_block)?;

        self.crc_table.set(node_lba, crc32(&*node_block));
        for k in 0..fold_blocks.count {
            if let Some(buf) = fold_blocks.bufs[k].as_ref() {
                self.crc_table.set(fold_blocks.lbas[k], crc32(&**buf));
            }
        }
        self.crc_table.set(BITMAP_LBA, crc32(self.bitmap.as_bytes()));

        let dev = &mut *self.dev;
        let layout = self.layout;
        let next_txn_id = &mut self.next_txn_id;
        let bitmap_bytes = self.bitmap.as_bytes();

        let empty: &[u8] = &[];
        let mut all_dirty: [(u32, &[u8]); MAX_CRC_TABLE_BLOCKS as usize] = [(0, empty); MAX_CRC_TABLE_BLOCKS as usize];
        let dirty_n = self
            .crc_table
            .materialise_dirty(&mut all_dirty)
            .ok_or(FsError::Invalid)?;

        let (crc0_op, high_ops) = if dirty_n > 0 && all_dirty[0].0 == CRC_TABLE_LBA {
            (Some(all_dirty[0]), &all_dirty[1..dirty_n])
        } else {
            (None, &all_dirty[..dirty_n])
        };

        let max_final_high = MAX_JOURNAL_OPS - 2 - fold_blocks.count - usize::from(crc0_op.is_some());
        let tail_high = if high_ops.len() > max_final_high {
            let pre_len = high_ops.len() - max_final_high;
            let mut cursor = 0usize;
            while cursor < pre_len {
                let end = (cursor + MAX_JOURNAL_OPS).min(pre_len);
                let txn_id = *next_txn_id;
                *next_txn_id = txn_id.saturating_add(1).max(1);
                journal::apply(dev, &layout, txn_id, &high_ops[cursor..end])?;
                cursor = end;
            }
            &high_ops[pre_len..]
        } else {
            high_ops
        };

        let mut final_ops: [(u32, &[u8]); MAX_JOURNAL_OPS] = [(0, empty); MAX_JOURNAL_OPS];
        final_ops[0] = (node_lba, &*node_block);
        final_ops[1] = (BITMAP_LBA, bitmap_bytes);
        let mut op_count = 2usize;
        for k in 0..fold_blocks.count {
            if let Some(buf) = fold_blocks.bufs[k].as_ref() {
                final_ops[op_count] = (fold_blocks.lbas[k], &**buf);
                op_count += 1;
            }
        }
        if let Some(op) = crc0_op {
            final_ops[op_count] = op;
            op_count += 1;
        }
        for &op in tail_high {
            final_ops[op_count] = op;
            op_count += 1;
        }
        debug_assert!(op_count <= MAX_JOURNAL_OPS);

        let txn_id = *next_txn_id;
        *next_txn_id = txn_id.saturating_add(1).max(1);
        journal::apply(dev, &layout, txn_id, &final_ops[..op_count])?;

        self.bitmap.mark_clean();
        self.crc_table.mark_clean();
        Ok(())
    }

    /// Atomically commit up to 2 unpinned in-place data block writes alongside
    /// an updated node block and all affected CRC-table blocks through a single
    /// journal transaction. Used by the unpinned directory update fast path so
    /// unpinned directory blocks stay in place (preserving root's initial LBA)
    /// while still being atomic against torn writes.
    pub(crate) fn commit_blocks_and_node(
        &mut self,
        id: u32,
        node: &Node,
        data_writes: &[(u32, &[u8; BLOCK_SIZE])],
    ) -> FsResult<()> {
        let fold = self.take_fold_for(id);
        self.refuse_if_meta_stale()?;
        let res = self.commit_blocks_and_node_inner(id, node, data_writes, fold.as_ref());
        if res.is_err() {
            self.resync_after_failed_commit(false);
        }
        res
    }

    fn commit_blocks_and_node_inner(
        &mut self,
        id: u32,
        node: &Node,
        data_writes: &[(u32, &[u8; BLOCK_SIZE])],
        fold: Option<&NodeFold>,
    ) -> FsResult<()> {
        if id >= self.sb.node_count || data_writes.len() > 2 {
            return Err(FsError::Invalid);
        }
        if !node_semantics_are_valid(
            id,
            node,
            self.sb.root_node,
            self.sb.node_count,
            self.sb.data_lba,
            self.sb.total_blocks,
        ) {
            return Err(FsError::Invalid);
        }
        for &(lba, _) in data_writes {
            if lba < self.sb.data_lba || lba >= self.sb.total_blocks {
                return Err(FsError::Invalid);
            }
        }
        self.crc_table.flush(self.dev).map_err(|_| FsError::Io)?;

        let node_lba = self.sb.node_table_lba + id / (NODES_PER_BLOCK as u32);
        let off = (id as usize % NODES_PER_BLOCK) * NODE_SIZE;
        let mut node_block = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
        self.dev
            .read_block(node_lba, &mut *node_block)
            .map_err(|_| FsError::Io)?;
        self.verify_node_block_crc(node_lba, &node_block)?;
        node_block[off..off + NODE_SIZE]
            .copy_from_slice(unsafe { core::slice::from_raw_parts((node as *const Node) as *const u8, NODE_SIZE) });
        let fold_blocks = self.stage_fold(fold, id, node_lba, &mut node_block)?;

        self.crc_table.set(node_lba, crc32(&*node_block));
        for k in 0..fold_blocks.count {
            if let Some(buf) = fold_blocks.bufs[k].as_ref() {
                self.crc_table.set(fold_blocks.lbas[k], crc32(&**buf));
            }
        }
        for &(lba, buf) in data_writes {
            self.crc_table.set(lba, crc32(buf.as_slice()));
        }

        let empty: &[u8] = &[];
        let mut ops: [(u32, &[u8]); MAX_JOURNAL_OPS] = [(0, empty); MAX_JOURNAL_OPS];
        let mut op_count = 0usize;
        for &(lba, buf) in data_writes {
            ops[op_count] = (lba, buf.as_slice());
            op_count += 1;
        }
        ops[op_count] = (node_lba, &*node_block);
        op_count += 1;
        for k in 0..fold_blocks.count {
            if let Some(buf) = fold_blocks.bufs[k].as_ref() {
                ops[op_count] = (fold_blocks.lbas[k], &**buf);
                op_count += 1;
            }
        }
        // `None` = the dirty CRC blocks do not fit beside the data, node and
        // fold blocks: refuse before the journal is touched (the caller's
        // resync drops the staged CRCs). commit_dir_updates keeps a folded
        // commit to sizes that fit, so this is a guard, not a path.
        let crc_ops = self
            .crc_table
            .materialise_dirty(&mut ops[op_count..])
            .ok_or(FsError::Invalid)?;
        op_count += crc_ops;
        debug_assert!(op_count <= MAX_JOURNAL_OPS);

        let txn_id = self.next_txn_id;
        self.next_txn_id = txn_id.saturating_add(1).max(1);
        journal::apply(self.dev, &self.layout, txn_id, &ops[..op_count])?;
        self.crc_table.mark_clean();
        Ok(())
    }

    /// Restore in-memory CRC entries for every LBA in `runs` back to the
    /// on-disk CRC table values (allocation-free). Returns `true` iff every
    /// CRC-table block read succeeded; caller marks the CRC table clean only
    /// after all rollbacks succeed.
    pub(crate) fn rollback_crc_for_runs(&mut self, runs: &[Extent]) -> bool {
        let mut cached_idx: Option<u32> = None;
        let Ok(mut blk) = BlockBuf::new_zeroed() else {
            return false;
        };
        for ext in runs {
            for k in 0..ext.blocks {
                let lba = ext.block + k;
                let idx = lba / CRC_ENTRIES_PER_BLOCK;
                if idx >= self.layout.crc_table_blocks {
                    continue;
                }
                if cached_idx != Some(idx) {
                    if self.dev.read_block(CRC_TABLE_LBA + idx, &mut *blk).is_err() {
                        return false;
                    }
                    cached_idx = Some(idx);
                }
                let off = ((lba % CRC_ENTRIES_PER_BLOCK) as usize) * 4;
                let orig = u32::from_le_bytes([blk[off], blk[off + 1], blk[off + 2], blk[off + 3]]);
                self.crc_table.set(lba, orig);
            }
        }
        true
    }

    /// Read the active snapshot's pinned-block bitmap if a snapshot is present.
    pub(crate) fn read_pinned_bitmap_opt(&self) -> FsResult<Option<BlockBuf>> {
        if self.sb.snapshot_present == SNAPSHOT_PRESENT_YES {
            Ok(Some(crate::snapshot::read_pinned_bitmap(self.dev, &self.layout)?))
        } else {
            Ok(None)
        }
    }

    /// True if an active snapshot pins `lba` (so modifying it in-place would
    /// corrupt the frozen snapshot).
    pub(crate) fn is_block_pinned_by_snapshot(&self, lba: u32) -> FsResult<bool> {
        if self.sb.snapshot_present != SNAPSHOT_PRESENT_YES {
            return Ok(false);
        }
        let pinned = crate::snapshot::read_pinned_bitmap(self.dev, &self.layout)?;
        Ok(BitmapAllocator::is_pinned_bit(&pinned, lba))
    }

    pub(crate) fn alloc_node(&mut self) -> FsResult<u32> {
        for id in 0..self.sb.node_count {
            if self.read_node(id)?.kind == NODE_KIND_UNUSED {
                return Ok(id);
            }
        }
        Err(FsError::NoSpaceNodes)
    }

    // -------- Block allocation --------

    /// Atomically persist `self.bitmap` and all dirty CRC-table blocks via
    /// the journal (splitting overflow high CRC blocks into pre-commit batches
    /// so `MAX_JOURNAL_OPS` is never exceeded). Keeps `BITMAP_LBA` and its
    /// `crc_table[BITMAP_LBA]` entry consistent across every crash cut.
    fn commit_bitmap_and_crc(&mut self) -> FsResult<()> {
        let dev = &mut *self.dev;
        let layout = self.layout;
        let next_txn_id = &mut self.next_txn_id;
        let bitmap_bytes = self.bitmap.as_bytes();

        let empty: &[u8] = &[];
        let mut all_dirty: [(u32, &[u8]); MAX_CRC_TABLE_BLOCKS as usize] = [(0, empty); MAX_CRC_TABLE_BLOCKS as usize];
        let dirty_n = self
            .crc_table
            .materialise_dirty(&mut all_dirty)
            .ok_or(FsError::Invalid)?;

        let (crc0_op, high_ops) = if dirty_n > 0 && all_dirty[0].0 == CRC_TABLE_LBA {
            (Some(all_dirty[0]), &all_dirty[1..dirty_n])
        } else {
            (None, &all_dirty[..dirty_n])
        };

        let max_final_high = MAX_JOURNAL_OPS - 1 - usize::from(crc0_op.is_some());
        let tail_high = if high_ops.len() > max_final_high {
            let pre_len = high_ops.len() - max_final_high;
            let mut cursor = 0usize;
            while cursor < pre_len {
                let end = (cursor + MAX_JOURNAL_OPS).min(pre_len);
                let txn_id = *next_txn_id;
                *next_txn_id = txn_id.saturating_add(1).max(1);
                journal::apply(dev, &layout, txn_id, &high_ops[cursor..end])?;
                cursor = end;
            }
            &high_ops[pre_len..]
        } else {
            high_ops
        };

        let mut final_ops: [(u32, &[u8]); MAX_JOURNAL_OPS] = [(0, empty); MAX_JOURNAL_OPS];
        final_ops[0] = (BITMAP_LBA, bitmap_bytes);
        let mut op_count = 1usize;
        if let Some(op) = crc0_op {
            final_ops[op_count] = op;
            op_count += 1;
        }
        for &op in tail_high {
            final_ops[op_count] = op;
            op_count += 1;
        }
        debug_assert!(op_count <= MAX_JOURNAL_OPS);

        let txn_id = *next_txn_id;
        *next_txn_id = txn_id.saturating_add(1).max(1);
        journal::apply(dev, &layout, txn_id, &final_ops[..op_count])?;

        self.bitmap.mark_clean();
        self.crc_table.mark_clean();
        Ok(())
    }

    pub(crate) fn alloc_run(&mut self, n: u32) -> FsResult<u32> {
        self.refuse_if_meta_stale()?;
        self.refuse_if_bitmap_corrupt()?;
        // When a snapshot is present, its bitmap copy pins every
        // block the snapshot references. The live allocator skips
        // those blocks so a future restore retains every byte the
        // snapshot captured. The read happens once per alloc — the
        // snapshot bitmap doesn't change during normal FS operation,
        // only on snapshot_create / restore.
        let pinned_buf: Option<BlockBuf> = if self.sb.snapshot_present == crate::format::SNAPSHOT_PRESENT_YES {
            Some(crate::snapshot::read_pinned_bitmap(self.dev, &self.layout)?)
        } else {
            None
        };
        let lba = match pinned_buf.as_deref() {
            Some(pinned) => self.bitmap.alloc_run_with_pinned(n, Some(pinned)),
            None => self.bitmap.alloc_run(n),
        }
        .ok_or(FsError::NoSpaceData)?;
        // Zero each newly-allocated (still unreferenced on-disk) data block and
        // flush before atomically journaling BITMAP_LBA + dirty CRC-table blocks.
        let res = (|| -> FsResult<()> {
            let zero = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
            let zero_crc = crc32(&*zero);
            for i in 0..n {
                self.dev.write_block(lba + i, &*zero).map_err(|_| FsError::Io)?;
                self.crc_table.set(lba + i, zero_crc);
            }
            self.dev.flush().map_err(|_| FsError::Io)?;
            self.crc_table.set(BITMAP_LBA, crc32(self.bitmap.as_bytes()));
            self.commit_bitmap_and_crc()
        })();
        if let Err(e) = res {
            self.resync_after_failed_commit(true);
            return Err(e);
        }
        Ok(lba)
    }

    pub(crate) fn free_run(&mut self, lba: u32, n: u32) -> FsResult<()> {
        self.refuse_if_meta_stale()?;
        self.refuse_if_bitmap_corrupt()?;
        self.bitmap.free_run(lba, n);
        self.crc_table.set(BITMAP_LBA, crc32(self.bitmap.as_bytes()));
        // Don't bother clearing the freed blocks' CRC entries; the
        // next alloc that takes them will overwrite. Commit bitmap + CRC
        // table atomically so a crash can never tear BITMAP_LBA from its CRC.
        if let Err(e) = self.commit_bitmap_and_crc() {
            self.resync_after_failed_commit(true);
            return Err(e);
        }
        Ok(())
    }

    /// Load the full validated extent list (inline + optional indirect block)
    /// for `node`. Rejects self-referencing indirect/xattr blocks, overlapping
    /// extents, and total allocated blocks exceeding the volume data region.
    /// Allocates fallibly on the kernel heap (at most `MAX_TOTAL_EXTENTS = 518`
    /// entries).
    pub(crate) fn load_node_extents(&self, node: &Node) -> FsResult<Vec<Extent>> {
        let inline_n = node.extent_count as usize;
        if inline_n > MAX_INLINE_EXTENTS {
            return Err(FsError::Corrupt);
        }
        let max_data_blocks = self.sb.total_blocks.saturating_sub(self.sb.data_lba);
        let xattr_lba = if node.xattr_extent.blocks == 0 {
            if node.xattr_extent.block != 0 {
                return Err(FsError::Corrupt);
            }
            None
        } else if node.xattr_extent.blocks == 1
            && extent_is_valid(node.xattr_extent, self.sb.data_lba, self.sb.total_blocks)
        {
            Some(node.xattr_extent.block)
        } else {
            return Err(FsError::Corrupt);
        };

        if node.indirect_extent_block == 0 {
            let mut exts = Vec::new();
            exts.try_reserve_exact(inline_n).map_err(|_| FsError::Io)?;
            let mut total_blocks = 0u32;
            let mut capacity_bytes = 0u64;
            for i in 0..inline_n {
                let e = node.extents[i];
                if !extent_is_valid(e, self.sb.data_lba, self.sb.total_blocks)
                    || xattr_lba.is_some_and(|xl| extent_covers_lba(e, xl))
                {
                    return Err(FsError::Corrupt);
                }
                for prev in &node.extents[..i] {
                    if extents_overlap(*prev, e) {
                        return Err(FsError::Corrupt);
                    }
                }
                total_blocks = total_blocks.checked_add(e.blocks).ok_or(FsError::Corrupt)?;
                if total_blocks > max_data_blocks {
                    return Err(FsError::Corrupt);
                }
                capacity_bytes = capacity_bytes
                    .checked_add((e.blocks as u64) * (BLOCK_SIZE as u64))
                    .ok_or(FsError::Corrupt)?;
                exts.push(e);
            }
            if (node.size_bytes as u64) > capacity_bytes {
                return Err(FsError::Corrupt);
            }
            return Ok(exts);
        }

        if !matches!(node.kind, NODE_KIND_FILE | NODE_KIND_DIR)
            || inline_n != MAX_INLINE_EXTENTS
            || xattr_lba == Some(node.indirect_extent_block)
        {
            return Err(FsError::Corrupt);
        }

        let mut ib_buf = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
        self.read_data_block(node.indirect_extent_block, &mut *ib_buf)?;
        let ind_count = IndirectExtentBlock::parse_header(&ib_buf).ok_or(FsError::Corrupt)?;
        if ind_count == 0 {
            return Err(FsError::Corrupt);
        }

        let total_n = inline_n + (ind_count as usize);
        let mut exts = Vec::new();
        exts.try_reserve_exact(total_n).map_err(|_| FsError::Io)?;
        let mut ranges: Vec<(u32, u32)> = Vec::new();
        ranges.try_reserve_exact(total_n).map_err(|_| FsError::Io)?;

        let mut total_blocks = 0u32;
        let mut capacity_bytes = 0u64;
        for &e in &node.extents[..inline_n] {
            if !extent_is_valid(e, self.sb.data_lba, self.sb.total_blocks)
                || extent_covers_lba(e, node.indirect_extent_block)
                || xattr_lba.is_some_and(|xl| extent_covers_lba(e, xl))
            {
                return Err(FsError::Corrupt);
            }
            total_blocks = total_blocks.checked_add(e.blocks).ok_or(FsError::Corrupt)?;
            if total_blocks > max_data_blocks {
                return Err(FsError::Corrupt);
            }
            capacity_bytes = capacity_bytes
                .checked_add((e.blocks as u64) * (BLOCK_SIZE as u64))
                .ok_or(FsError::Corrupt)?;
            exts.push(e);
            ranges.push((e.block, e.block + e.blocks));
        }

        for i in 0..(ind_count as usize) {
            let e = IndirectExtentBlock::read_extent(&ib_buf, i);
            if !extent_is_valid(e, self.sb.data_lba, self.sb.total_blocks)
                || extent_covers_lba(e, node.indirect_extent_block)
                || xattr_lba.is_some_and(|xl| extent_covers_lba(e, xl))
            {
                return Err(FsError::Corrupt);
            }
            total_blocks = total_blocks.checked_add(e.blocks).ok_or(FsError::Corrupt)?;
            if total_blocks > max_data_blocks {
                return Err(FsError::Corrupt);
            }
            capacity_bytes = capacity_bytes
                .checked_add((e.blocks as u64) * (BLOCK_SIZE as u64))
                .ok_or(FsError::Corrupt)?;
            exts.push(e);
            ranges.push((e.block, e.block + e.blocks));
        }

        if (node.size_bytes as u64) > capacity_bytes {
            return Err(FsError::Corrupt);
        }
        if node.kind == NODE_KIND_DIR
            && (node.child_count as u64) > (total_blocks as u64).saturating_mul(DIRENT_SLOTS_PER_BLOCK as u64)
        {
            return Err(FsError::Corrupt);
        }

        ranges.sort_unstable_by_key(|&(start, _)| start);
        for pair in ranges.windows(2) {
            if pair[0].1 > pair[1].0 {
                return Err(FsError::Corrupt);
            }
        }

        Ok(exts)
    }

    /// Total allocated data blocks owned by `node` across inline + indirect
    /// extents (excluding the indirect extent block itself and xattr block).
    #[allow(dead_code)] // also exercised by hosted tests
    pub(crate) fn node_total_blocks(&self, node: &Node) -> FsResult<u32> {
        if node.indirect_extent_block == 0 {
            return Ok(node.total_blocks());
        }
        let exts = self.load_node_extents(node)?;
        let mut total = 0u32;
        for e in &exts {
            total = total.checked_add(e.blocks).ok_or(FsError::Corrupt)?;
        }
        Ok(total)
    }

    /// Atomically free all data extents, any indirect extent block, and any
    /// xattr block owned by `node`, then clear `node_id` to `Node::unused()`
    /// through the journal. Any active snapshot bitmap still pins the freed
    /// LBAs until restored.
    pub(crate) fn free_node_and_extents(&mut self, node_id: u32, node: &Node, exts: &[Extent]) -> FsResult<()> {
        self.sync()?;
        for e in exts {
            if e.blocks > 0 && e.block != 0 {
                self.bitmap.free_run(e.block, e.blocks);
            }
        }
        if node.indirect_extent_block != 0 {
            self.bitmap.mark_free(node.indirect_extent_block);
        }
        // v8 — also free the per-node xattr block.
        if node.xattr_extent.blocks > 0 && node.xattr_extent.block != 0 {
            self.bitmap.free_run(node.xattr_extent.block, node.xattr_extent.blocks);
        }
        let mut zero = Node::unused();
        zero.parent_id = INVALID_NODE_ID;
        self.commit_node_and_bitmap(node_id, &zero)
    }

    /// Read a *data* block (LBA >= data_lba) and verify its
    /// per-block CRC before handing bytes to callers. fsck still
    /// uses raw block reads so it can report and repair corruption
    /// instead of being blocked by the first mismatch.
    pub(crate) fn read_data_block(&self, lba: u32, dst: &mut [u8]) -> FsResult<()> {
        if lba < self.sb.data_lba || lba >= self.sb.total_blocks || dst.len() != BLOCK_SIZE {
            return Err(FsError::Invalid);
        }
        self.dev.read_block(lba, dst).map_err(|_| FsError::Io)?;
        let want_crc = self.crc_table.get(lba).ok_or(FsError::Corrupt)?;
        let got_crc = crc32(dst);
        if want_crc != got_crc {
            self.dev.check_failed();
            return Err(FsError::Corrupt);
        }
        Ok(())
    }

    /// `read_data_block` for a run of consecutive data blocks, moved in as
    /// few device calls as it allows. Every block's CRC is checked; on any
    /// error `dst` is zeroed, so no unverified byte reaches the caller.
    pub(crate) fn read_data_run(&self, lba: u32, dst: &mut [u8]) -> FsResult<()> {
        let run = run_lbas(lba, dst.len()).map_err(|_| FsError::Invalid)?;
        if run.start < self.sb.data_lba || run.end > self.sb.total_blocks {
            return Err(FsError::Invalid);
        }
        let mut r = self.dev.read_blocks(lba, dst).map_err(|_| FsError::Io);
        if r.is_ok()
            && !run
                .zip(dst.chunks_exact(BLOCK_SIZE))
                .all(|(i, block)| self.crc_table.get(i) == Some(crc32(block)))
        {
            self.dev.check_failed();
            r = Err(FsError::Corrupt);
        }
        if r.is_err() {
            dst.fill(0);
        }
        r
    }

    /// Write a *data* block (LBA >= data_lba). Updates the CRC
    /// table in lockstep. Use this for every file/dir-children
    /// block write so fsck can verify integrity later.
    pub(crate) fn write_data_block(&mut self, lba: u32, src: &[u8]) -> FsResult<()> {
        if lba < self.sb.data_lba || lba >= self.sb.total_blocks || src.len() != BLOCK_SIZE {
            return Err(FsError::Invalid);
        }
        self.refuse_if_meta_stale()?;
        self.refuse_if_bitmap_corrupt()?;
        self.dev.write_block(lba, src).map_err(|_| FsError::Io)?;
        self.dev.flush().map_err(|_| FsError::Io)?;
        self.crc_table.set(lba, crc32(src));
        self.crc_table.flush(self.dev).map_err(|_| FsError::Io)?;
        self.dev.flush().map_err(|_| FsError::Io)?;
        Ok(())
    }

    pub(crate) fn validate_name(&self, name: &[u8]) -> FsResult<()> {
        if name.is_empty() || name.len() > NAME_MAX {
            return Err(FsError::NameTooLong);
        }
        if !is_valid_dirent_name(name) {
            return Err(FsError::Invalid);
        }
        Ok(())
    }
}

fn read_superblock(block: &[u8]) -> Superblock {
    let mut sb = Superblock {
        magic: 0,
        version: 0,
        block_size: 0,
        total_blocks: 0,
        node_count: 0,
        root_node: ROOT_NODE_ID,
        bitmap_lba: 0,
        crc_table_lba: 0,
        crc_table_blocks: 0,
        node_table_lba: 0,
        node_table_blocks: 0,
        data_lba: 0,
        free_blocks: 0,
        sb_crc32: 0,
        journal_lba: 0,
        journal_blocks: 0,
        encrypted: crate::format::ENCRYPTED_NO,
        kdf_m_cost_kib: 0,
        kdf_t_cost: 0,
        kdf_p_cost: 0,
        kdf_salt: [0; crate::format::SALT_BYTES],
        snapshot_lba: 0,
        snapshot_blocks: 0,
        snapshot_present: crate::format::SNAPSHOT_PRESENT_NO,
        snapshot_reserved: 0,
        snapshot_timestamp_ns: 0,
        owner_guid: [0; OWNER_GUID_BYTES],
    };
    let raw = unsafe {
        core::slice::from_raw_parts_mut(
            (&mut sb) as *mut Superblock as *mut u8,
            core::mem::size_of::<Superblock>(),
        )
    };
    raw.copy_from_slice(&block[..core::mem::size_of::<Superblock>()]);
    sb
}

pub(crate) fn compute_sb_crc(sb: &Superblock) -> u32 {
    let mut copy = *sb;
    copy.sb_crc32 = 0;
    let raw = unsafe {
        core::slice::from_raw_parts(
            (&copy as *const Superblock) as *const u8,
            core::mem::size_of::<Superblock>(),
        )
    };
    crc32(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::{
        COMPAT_DATA_LBA as DATA_LBA, COMPAT_JOURNAL_LBA as JOURNAL_LBA, COMPAT_SNAPSHOT_LBA as SNAPSHOT_LBA, NODE_COUNT,
    };
    use crate::test_support::VecBlockDev;

    #[test]
    fn crafted_directory_child_count_is_rejected_before_indexing() {
        let mut node = Node::unused();
        node.kind = NODE_KIND_DIR;
        node.parent_id = ROOT_NODE_ID;
        node.link_count = 1;
        assert!(node.set_name(b"dir"));
        node.extents[0] = Extent {
            block: DATA_LBA,
            blocks: 1,
        };
        node.extent_count = 1;

        let mut encoded = [0u8; NODE_SIZE];
        encoded.copy_from_slice(unsafe { core::slice::from_raw_parts((&node as *const Node).cast::<u8>(), NODE_SIZE) });
        let child_count_offset = 3 * core::mem::size_of::<u32>();
        encoded[child_count_offset..child_count_offset + 4].copy_from_slice(&(DIR_MAX_CHILDREN + 1).to_le_bytes());
        let crafted = unsafe { core::ptr::read_unaligned(encoded.as_ptr().cast::<Node>()) };

        assert!(!node_semantics_are_valid(
            1,
            &crafted,
            ROOT_NODE_ID,
            NODE_COUNT,
            DATA_LBA,
            DATA_LBA + 8,
        ));
    }

    #[test]
    fn mkfs_stamps_owner_guid_and_open_enforces_it() {
        let mut dev = VecBlockDev::new(64);
        assert!(crate::mkfs::format(&mut dev).is_ok());

        // Freshly formatted volume carries DUETOS_OWNER_GUID and opens cleanly.
        {
            let fs = Fs::open(&mut dev).expect("fresh DuetFS v9 should open");
            assert_eq!(fs.superblock().version, VERSION);
            assert_eq!(fs.superblock().owner_guid, DUETOS_OWNER_GUID);
        }

        // Tamper owner_guid AND recompute a valid superblock CRC32: a foreign
        // volume matching magic + layout + CRC without DUETOS_OWNER_GUID must
        // still be refused with FsError::Invalid.
        let mut sb_block = dev.blocks[SUPERBLOCK_LBA as usize];
        let mut sb = read_superblock(&sb_block);
        sb.owner_guid[0] ^= 0xFF;
        sb.sb_crc32 = 0;
        sb.sb_crc32 = compute_sb_crc(&sb);
        let raw = unsafe {
            core::slice::from_raw_parts(
                (&sb as *const Superblock).cast::<u8>(),
                core::mem::size_of::<Superblock>(),
            )
        };
        sb_block[..raw.len()].copy_from_slice(raw);
        dev.blocks[SUPERBLOCK_LBA as usize] = sb_block;

        assert!(matches!(Fs::open(&mut dev), Err(FsError::Invalid)));

        // Restore owner_guid + CRC, then corrupt a field without updating CRC
        // to verify CRC mismatch still reports FsError::Corrupt.
        sb.owner_guid = DUETOS_OWNER_GUID;
        sb.sb_crc32 = 0;
        sb.sb_crc32 = compute_sb_crc(&sb);
        let raw_ok = unsafe {
            core::slice::from_raw_parts(
                (&sb as *const Superblock).cast::<u8>(),
                core::mem::size_of::<Superblock>(),
            )
        };
        sb_block[..raw_ok.len()].copy_from_slice(raw_ok);
        dev.blocks[SUPERBLOCK_LBA as usize] = sb_block;
        assert!(Fs::open(&mut dev).is_ok());

        dev.blocks[SUPERBLOCK_LBA as usize][core::mem::offset_of!(Superblock, free_blocks)] ^= 0x01;
        assert!(matches!(Fs::open(&mut dev), Err(FsError::Corrupt)));
    }

    #[test]
    fn old_v8_superblock_version_is_rejected() {
        let mut dev = VecBlockDev::new(64);
        assert!(crate::mkfs::format(&mut dev).is_ok());
        let mut sb_block = dev.blocks[SUPERBLOCK_LBA as usize];
        let mut sb = read_superblock(&sb_block);
        sb.version = 8;
        sb.sb_crc32 = 0;
        sb.sb_crc32 = compute_sb_crc(&sb);
        let raw = unsafe {
            core::slice::from_raw_parts(
                (&sb as *const Superblock).cast::<u8>(),
                core::mem::size_of::<Superblock>(),
            )
        };
        sb_block[..raw.len()].copy_from_slice(raw);
        dev.blocks[SUPERBLOCK_LBA as usize] = sb_block;
        assert!(matches!(Fs::open(&mut dev), Err(FsError::Invalid)));
    }

    #[test]
    fn file_roundtrip_and_clean_fsck_on_v9_volume() {
        let mut dev = VecBlockDev::new(64);
        assert!(crate::mkfs::format(&mut dev).is_ok());
        let mut fs = Fs::open(&mut dev).expect("open v9");
        let dir_id = fs.create_dir(ROOT_NODE_ID, b"etc").expect("mkdir /etc");
        let file_id = fs.create_file(dir_id, b"motd").expect("create /etc/motd");
        let payload = b"DuetFS v9 owner-GUID verified\n";
        let wrote = fs.write_at(file_id, 0, payload).expect("write");
        assert_eq!(wrote as usize, payload.len());

        let mut buf = [0u8; 64];
        let got = fs.read_at(file_id, 0, &mut buf).expect("read");
        assert_eq!(&buf[..got as usize], payload);

        let report = fs.fsck(false).expect("fsck");
        assert_eq!(report.leaked_blocks, 0);
        assert_eq!(report.missing_blocks, 0);
        assert_eq!(report.orphan_nodes, 0);
        assert_eq!(report.bad_extents, 0);
        assert_eq!(report.block_crc_mismatch, 0);
        assert_eq!(report.link_count_mismatch, 0);
    }

    #[test]
    fn journal_replay_rejects_superblock_journal_snapshot_and_oob_targets() {
        let mut dev = VecBlockDev::new(64);
        assert!(crate::mkfs::format(&mut dev).is_ok());

        let hostile_payload = [0xAAu8; BLOCK_SIZE];
        let layout = DiskLayout::for_total_blocks(64).expect("64-block layout");
        // Direct apply/inject APIs must refuse protected and OOB targets.
        for bad_target in [SUPERBLOCK_LBA, JOURNAL_LBA, JOURNAL_LBA + 1, SNAPSHOT_LBA, 64, u32::MAX] {
            assert!(matches!(
                journal::apply(&mut dev, &layout, 1, &[(bad_target, &hostile_payload)]),
                Err(FsError::Invalid)
            ));
            assert!(matches!(
                journal::inject_committed_for_test(&mut dev, &layout, 1, &[(bad_target, &hostile_payload)]),
                Err(FsError::Invalid)
            ));
        }

        // Craft an on-disk COMMITTED journal descriptor targeting SUPERBLOCK_LBA
        // with valid descriptor and payload CRCs: Fs::open must refuse replay
        // with FsError::Corrupt and leave the superblock untouched.
        let orig_sb = dev.blocks[SUPERBLOCK_LBA as usize];
        dev.blocks[(JOURNAL_LBA + 1) as usize] = hostile_payload;
        let mut desc = journal::JournalDescriptor::empty();
        desc.state = crate::format::JOURNAL_STATE_COMMITTED;
        desc.txn_id = 7;
        desc.op_count = 1;
        desc.targets[0] = SUPERBLOCK_LBA;
        desc.payload_crcs[0] = crc32(&hostile_payload);
        let raw_zero = unsafe {
            core::slice::from_raw_parts(
                (&desc as *const journal::JournalDescriptor).cast::<u8>(),
                core::mem::size_of::<journal::JournalDescriptor>(),
            )
        };
        desc.descriptor_crc = crc32(raw_zero);
        let raw_desc = unsafe {
            core::slice::from_raw_parts(
                (&desc as *const journal::JournalDescriptor).cast::<u8>(),
                core::mem::size_of::<journal::JournalDescriptor>(),
            )
        };
        dev.blocks[JOURNAL_LBA as usize] = [0u8; BLOCK_SIZE];
        dev.blocks[JOURNAL_LBA as usize][..raw_desc.len()].copy_from_slice(raw_desc);

        assert!(matches!(Fs::open(&mut dev), Err(FsError::Corrupt)));
        assert_eq!(dev.blocks[SUPERBLOCK_LBA as usize], orig_sb);
    }

    #[test]
    fn xattr_block_full_returns_nospace_without_evicting_existing_entries() {
        let mut dev = VecBlockDev::new(64);
        assert!(crate::mkfs::format(&mut dev).is_ok());
        let mut fs = Fs::open(&mut dev).expect("open");
        let file_id = fs.create_file(ROOT_NODE_ID, b"sec").expect("create");

        // Embedded NUL in xattr name must be rejected.
        assert!(matches!(
            fs.xattr_set(file_id, b"user.a\0b", b"v"),
            Err(FsError::Invalid)
        ));

        // Fill the 4 KiB xattr block with 3 large security xattrs (3 * ~1038 B = ~3114 B).
        let big = [0x5Au8; 1024];
        fs.xattr_set(file_id, b"security.k0", &big).expect("set k0");
        fs.xattr_set(file_id, b"security.k1", &big).expect("set k1");
        fs.xattr_set(file_id, b"security.k2", &big).expect("set k2");

        // A 4th 1024-byte xattr cannot fit alongside the 3 existing ones; it
        // must fail with NoSpaceData and leave security.k0..k2 intact.
        assert!(matches!(
            fs.xattr_set(file_id, b"user.overflow", &big),
            Err(FsError::NoSpaceData)
        ));
        let mut out = [0u8; 1024];
        for key in [b"security.k0" as &[u8], b"security.k1", b"security.k2"] {
            let n = fs.xattr_get(file_id, key, &mut out).expect("existing xattr preserved");
            assert_eq!(n, 1024);
            assert_eq!(out, big);
        }

        // fsck must account for the live xattr block (0 leaked, 0 missing) and
        // preserve it across repair=true.
        let rep = fs.fsck(false).expect("fsck with xattr");
        assert_eq!(rep.leaked_blocks, 0);
        assert_eq!(rep.missing_blocks, 0);
        assert_eq!(rep.bad_extents, 0);
        let rep2 = fs.fsck(true).expect("fsck repair with xattr");
        assert_eq!(rep2.leaked_blocks, 0);
        let n = fs
            .xattr_get(file_id, b"security.k0", &mut out)
            .expect("xattr survives fsck repair");
        assert_eq!(n, 1024);
    }

    #[test]
    fn snapshot_restore_rejects_corrupt_crc_and_extend_respects_pinned_blocks() {
        let mut dev = VecBlockDev::new(64);
        assert!(crate::mkfs::format(&mut dev).is_ok());

        // Create two adjacent files: file A (block D+1) and file B (block D+2).
        {
            let mut fs = Fs::open(&mut dev).expect("open");
            let a = fs.create_file(ROOT_NODE_ID, b"a.bin").expect("create a");
            let b = fs.create_file(ROOT_NODE_ID, b"b.bin").expect("create b");
            fs.write_at(a, 0, &[0x11u8; 4096]).expect("write a");
            fs.write_at(b, 0, &[0x22u8; 4096]).expect("write b");
        }

        // Snapshot, then unlink b.bin (freeing block D+2 in live bitmap, while
        // the snapshot bitmap still pins D+2!).
        crate::snapshot::create(&mut dev, 999).expect("snapshot create");
        {
            let mut fs = Fs::open(&mut dev).expect("open");
            fs.unlink(ROOT_NODE_ID, b"b.bin").expect("unlink b");
            // Grow a.bin into a second block: try_extend_extent MUST NOT claim
            // snapshot-pinned block D+2!
            let a = fs.lookup_path(b"/a.bin").expect("lookup a");
            fs.write_at(a.node_id, 4096, &[0x33u8; 4096]).expect("grow a");
        }

        // Tamper snapshot SB CRC: restore must refuse with Corrupt.
        let snap_sb_lba = (SNAPSHOT_LBA + crate::format::SNAPSHOT_SB_OFFSET) as usize;
        dev.blocks[snap_sb_lba][core::mem::offset_of!(Superblock, free_blocks)] ^= 0x01;
        assert!(matches!(crate::snapshot::restore(&mut dev), Err(FsError::Corrupt)));
        dev.blocks[snap_sb_lba][core::mem::offset_of!(Superblock, free_blocks)] ^= 0x01;

        // Valid restore must bring back b.bin with its exact 0x22 payload intact!
        crate::snapshot::restore(&mut dev).expect("snapshot restore");
        let fs = Fs::open(&mut dev).expect("open after restore");
        let b = fs.lookup_path(b"/b.bin").expect("b restored");
        let mut buf = [0u8; 4096];
        let got = fs.read_at(b.node_id, 0, &mut buf).expect("read b");
        assert_eq!(got, 4096);
        assert_eq!(buf, [0x22u8; 4096]);
    }

    #[test]
    fn write_at_rejects_offset_overflow_and_zeroes_sparse_gap() {
        let mut dev = VecBlockDev::new(64);
        assert!(crate::mkfs::format(&mut dev).is_ok());
        let mut fs = Fs::open(&mut dev).expect("open");
        let id = fs.create_file(ROOT_NODE_ID, b"gap.bin").expect("create");

        // u32 overflow in offset + src.len() must fail with Invalid.
        assert!(matches!(
            fs.write_at(id, u32::MAX - 2, b"abcdef"),
            Err(FsError::Invalid)
        ));

        // Write 16 bytes of 0xEE, shrink to 4, then sparse-write at offset 12:
        // gap [4..12) must read back as zero.
        fs.write_at(id, 0, &[0xEEu8; 16]).expect("write initial");
        fs.truncate(id, 4).expect("truncate down");
        fs.write_at(id, 12, b"TAIL").expect("sparse write");
        let mut buf = [0xFFu8; 16];
        let got = fs.read_at(id, 0, &mut buf).expect("read back");
        assert_eq!(got, 16);
        assert_eq!(&buf[0..4], &[0xEEu8; 4]);
        assert_eq!(&buf[4..12], &[0u8; 8]);
        assert_eq!(&buf[12..16], b"TAIL");
    }

    #[test]
    fn fs_struct_and_bitmap_allocator_stay_small_on_stack() {
        assert!(
            core::mem::size_of::<BitmapAllocator>() <= 64,
            "BitmapAllocator must stay heap-backed (got {} bytes)",
            core::mem::size_of::<BitmapAllocator>()
        );
        assert!(
            core::mem::size_of::<Fs<'_, VecBlockDev>>() <= 512,
            "Fs<'_, _> must stay small on the kernel stack (got {} bytes)",
            core::mem::size_of::<Fs<'_, VecBlockDev>>()
        );
    }
}
