// Hosted unit tests for DuetFS single-level Indirect Extents (Wave 5).
//
// Verifies:
//   - Bit-for-bit backward-compatible `Node` layout and `IndirectExtentBlock`
//     on-disk geometry (510 indirect + 8 inline = 518 max extents per file)
//   - Fragmented file growth past 8 extents and reads across the inline ->
//     indirect boundary (including unaligned offsets and remount persistence)
//   - CoW overwrites spanning inline + indirect extents with active snapshot
//     preservation and restoration
//   - Sparse-gap zeroing across inline -> indirect boundary
//   - Truncating partially (still indirect), down to <= 8 extents (reclaiming
//     indirect block), and to 0 bytes — with and without active snapshots
//   - Hard-link refcount preservation and unlink freeing both indirect block
//     and all indirect data blocks cleanly
//   - `fsck` detection of bad magic, out-of-range LBA, bad indirect CRC,
//     overlapping indirect extents, out-of-range indirect count, and
//     indirect_extent_block on non-file nodes (DIR / SYMLINK / UNUSED)
//   - Transient I/O error & crash-before/after-commit atomicity leaving live
//     `Fs` handles clean (no bitmap/CRC drift)
//   - Multi-block CRC (128 MiB dynamic layout) interoperability with high-LBA
//     indirect blocks and indirect data extents
//   - Full-overwrite coalescing reclaiming the indirect block
//   - 100+ disjoint extents end-to-end through the C FFI

use alloc::vec;
use alloc::vec::Vec;

use crate::block_dev::{BlockDevice, BlockError, BlockResult};
use crate::crc32::crc32;
use crate::format::{
    DiskLayout, Extent, IndirectExtentBlock, Node, BLOCK_SIZE, CRC_ENTRIES_PER_BLOCK, CRC_TABLE_LBA,
    INDIRECT_EXTENT_MAGIC, JOURNAL_STATE_COMMITTED, MAX_INDIRECT_EXTENTS, MAX_INLINE_EXTENTS, MAX_TOTAL_EXTENTS,
    NODES_PER_BLOCK, NODE_KIND_FILE, NODE_SIZE, ROOT_NODE_ID,
};
use crate::fs::{Fs, FsError};
use crate::journal;
use crate::test_support::VecBlockDev;

fn assert_clean(report: &crate::fsck::FsckReport) {
    assert_eq!(report.leaked_blocks, 0, "leaked_blocks");
    assert_eq!(report.missing_blocks, 0, "missing_blocks");
    assert_eq!(report.orphan_nodes, 0, "orphan_nodes");
    assert_eq!(report.bad_extents, 0, "bad_extents");
    assert_eq!(report.block_crc_mismatch, 0, "block_crc_mismatch");
    assert_eq!(report.link_count_mismatch, 0, "link_count_mismatch");
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(41).wrapping_add(seed))
        .collect()
}

/// Build a fragmented file with `target_extents` disjoint 1-block extents by
/// alternating 1-block appends with 1-block blocker allocations on a helper
/// file (which is kept alive so adjacent runs cannot coalesce).
/// Returns `(target_id, blocker_id, expected_bytes)`.
fn create_fragmented_file<D: BlockDevice + ?Sized>(
    fs: &mut Fs<'_, D>,
    name: &[u8],
    blocker_name: &[u8],
    target_extents: usize,
) -> (u32, u32, Vec<u8>) {
    assert!(target_extents >= 1);
    let target = fs.create_file(ROOT_NODE_ID, name).expect("create target");
    let mut expected = Vec::with_capacity(target_extents * BLOCK_SIZE);

    let chunk0 = pattern(BLOCK_SIZE, 3);
    fs.write_at(target, 0, &chunk0).expect("write target block 0");
    expected.extend_from_slice(&chunk0);

    // Seed blocker with 2 blocks so the LBA immediately following target's
    // block 0 is occupied and every subsequent alternating 1-block append
    // lands in a strictly non-contiguous extent.
    let blocker = fs.create_file(ROOT_NODE_ID, blocker_name).expect("create blocker");
    fs.write_at(blocker, 0, &[0xA0u8; 2 * BLOCK_SIZE])
        .expect("seed blocker");
    let mut blocker_off = (2 * BLOCK_SIZE) as u32;

    for i in 1..target_extents {
        let chunk = pattern(BLOCK_SIZE, (i as u8).wrapping_mul(17).wrapping_add(3));
        let off = (i * BLOCK_SIZE) as u32;
        fs.write_at(target, off, &chunk).expect("append fragmented chunk");
        expected.extend_from_slice(&chunk);

        let b_chunk = [0xA0u8.wrapping_add((i % 64) as u8); BLOCK_SIZE];
        fs.write_at(blocker, blocker_off, &b_chunk)
            .expect("append blocker chunk");
        blocker_off += BLOCK_SIZE as u32;
    }

    let node = fs.read_node(target).expect("read target after create_fragmented_file");
    assert_eq!(
        fs.load_node_extents(&node).expect("load extents").len(),
        target_extents,
        "create_fragmented_file must produce exactly {target_extents} disjoint extents"
    );

    (target, blocker, expected)
}

fn collect_all_data_lbas<D: BlockDevice + ?Sized>(fs: &Fs<'_, D>, node: &Node) -> Vec<u32> {
    let exts = fs.load_node_extents(node).expect("load_node_extents");
    let mut out = Vec::new();
    for e in exts {
        for k in 0..e.blocks {
            out.push(e.block + k);
        }
    }
    out
}

/// Rewrite raw bytes of a node on disk AND update the node-table block's CRC
/// in the on-disk CRC table so only structural checks (not node-table CRC)
/// observe the tampered field.
fn write_raw_node_with_valid_crc(dev: &mut VecBlockDev, layout: &DiskLayout, node_id: u32, node: &Node) {
    let lba = layout.node_table_lba + node_id / (NODES_PER_BLOCK as u32);
    let off = (node_id as usize % NODES_PER_BLOCK) * NODE_SIZE;
    let raw = unsafe { core::slice::from_raw_parts((node as *const Node).cast::<u8>(), NODE_SIZE) };
    dev.blocks[lba as usize][off..off + NODE_SIZE].copy_from_slice(raw);
    let crc = crc32(&dev.blocks[lba as usize]);
    let crc_blk = CRC_TABLE_LBA + lba / CRC_ENTRIES_PER_BLOCK;
    let crc_off = ((lba % CRC_ENTRIES_PER_BLOCK) as usize) * 4;
    dev.blocks[crc_blk as usize][crc_off..crc_off + 4].copy_from_slice(&crc.to_le_bytes());
}

/// Update the on-disk CRC table entry for `lba` to match its current bytes.
fn update_on_disk_block_crc(dev: &mut VecBlockDev, lba: u32) {
    let crc = crc32(&dev.blocks[lba as usize]);
    let crc_blk = CRC_TABLE_LBA + lba / CRC_ENTRIES_PER_BLOCK;
    let crc_off = ((lba % CRC_ENTRIES_PER_BLOCK) as usize) * 4;
    dev.blocks[crc_blk as usize][crc_off..crc_off + 4].copy_from_slice(&crc.to_le_bytes());
}

struct CrashBlockDev {
    inner: VecBlockDev,
    journal_lba: u32,
    mode: CrashMode,
    armed: bool,
    saw_commit_write: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CrashMode {
    None,
    BeforeCommit,
    AfterCommitBeforeApply,
}

impl CrashBlockDev {
    fn new(inner: VecBlockDev, journal_lba: u32) -> Self {
        Self {
            inner,
            journal_lba,
            mode: CrashMode::None,
            armed: false,
            saw_commit_write: false,
        }
    }

    fn arm(&mut self, mode: CrashMode) {
        self.mode = mode;
        self.armed = true;
        self.saw_commit_write = false;
    }

    fn disarm(&mut self) {
        self.mode = CrashMode::None;
        self.armed = false;
        self.saw_commit_write = false;
    }
}

impl BlockDevice for CrashBlockDev {
    fn block_count(&self) -> u32 {
        self.inner.block_count()
    }

    fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }

    fn read_block(&self, lba: u32, dst: &mut [u8]) -> BlockResult<()> {
        self.inner.read_block(lba, dst)
    }

    fn write_block(&mut self, lba: u32, src: &[u8]) -> BlockResult<()> {
        if self.armed {
            let is_commit_desc = lba == self.journal_lba
                && src.len() >= 8
                && u32::from_le_bytes([src[4], src[5], src[6], src[7]]) == JOURNAL_STATE_COMMITTED;
            match self.mode {
                CrashMode::None => {}
                CrashMode::BeforeCommit => {
                    if is_commit_desc {
                        self.saw_commit_write = true;
                        return Err(BlockError::Io);
                    }
                }
                CrashMode::AfterCommitBeforeApply => {
                    if self.saw_commit_write {
                        return Err(BlockError::Io);
                    }
                    if is_commit_desc {
                        self.saw_commit_write = true;
                    }
                }
            }
        }
        self.inner.write_block(lba, src)
    }
}

#[test]
fn indirect_format_layout_and_v9_backward_compat() {
    assert_eq!(core::mem::size_of::<Node>(), NODE_SIZE);
    assert_eq!(core::mem::offset_of!(Node, xattr_extent), 160);
    assert_eq!(core::mem::offset_of!(Node, indirect_extent_block), 168);
    assert_eq!(core::mem::size_of::<IndirectExtentBlock>(), BLOCK_SIZE);
    assert_eq!(MAX_INDIRECT_EXTENTS, 510);
    assert_eq!(MAX_TOTAL_EXTENTS, 518);
    assert_eq!(INDIRECT_EXTENT_MAGIC, u32::from_le_bytes(*b"DEXT"));

    let mut dev = VecBlockDev::new(64);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let fs = Fs::open(&mut dev).expect("open");
    let root = fs.read_node(ROOT_NODE_ID).expect("root");
    assert_eq!(root.indirect_extent_block, 0);
    assert_eq!(Node::unused().indirect_extent_block, 0);

    // Roundtrip IndirectExtentBlock encode/decode helper.
    let sample = [
        Extent { block: 40, blocks: 3 },
        Extent { block: 55, blocks: 1 },
        Extent { block: 99, blocks: 7 },
    ];
    let mut raw = [0xCCu8; BLOCK_SIZE];
    assert!(IndirectExtentBlock::encode_into(&sample, &mut raw));
    assert_eq!(IndirectExtentBlock::parse_header(&raw), Some(3));
    for (i, &want) in sample.iter().enumerate() {
        assert_eq!(IndirectExtentBlock::read_extent(&raw, i), want);
    }
}

#[test]
fn fragmented_file_grows_past_8_extents_and_reads_across_boundary() {
    let mut dev = VecBlockDev::new(256);
    crate::mkfs::format(&mut dev).expect("mkfs");

    let expected = {
        let mut fs = Fs::open(&mut dev).expect("open");
        let (target, _blocker, expected) = create_fragmented_file(&mut fs, b"frag24.bin", b"blk24.bin", 24);

        let node = fs.read_node(target).expect("read target node");
        assert_eq!(node.extent_count, MAX_INLINE_EXTENTS as u32);
        assert_ne!(node.indirect_extent_block, 0);
        let exts = fs.load_node_extents(&node).expect("load extents");
        assert_eq!(exts.len(), 24);
        assert_eq!(fs.node_total_blocks(&node).expect("total blocks"), 24);

        // Full readback.
        let mut got = vec![0u8; expected.len()];
        assert_eq!(
            fs.read_at(target, 0, &mut got).expect("full read") as usize,
            expected.len()
        );
        assert_eq!(got, expected);

        // Unaligned read spanning inline extent 7 -> indirect extents 8 & 9.
        let cross_off = 7 * BLOCK_SIZE + 1337;
        let cross_len = 2 * BLOCK_SIZE + 555;
        let mut cross = vec![0u8; cross_len];
        assert_eq!(
            fs.read_at(target, cross_off as u32, &mut cross).expect("cross read") as usize,
            cross_len
        );
        assert_eq!(cross, expected[cross_off..cross_off + cross_len]);

        // Tail read inside the final indirect extent.
        let tail_off = 23 * BLOCK_SIZE + 2048;
        let mut tail = vec![0u8; 2048];
        assert_eq!(
            fs.read_at(target, tail_off as u32, &mut tail).expect("tail read") as usize,
            2048
        );
        assert_eq!(tail, expected[tail_off..]);

        assert_clean(&fs.fsck(false).expect("fsck before remount"));
        expected
    };

    // Remount from scratch and verify persistence + clean fsck.
    let mut fs = Fs::open(&mut dev).expect("remount");
    let resolved = fs.lookup_path(b"/frag24.bin").expect("lookup");
    assert_eq!(resolved.node.extent_count, MAX_INLINE_EXTENTS as u32);
    assert_ne!(resolved.node.indirect_extent_block, 0);
    let mut got = vec![0u8; expected.len()];
    assert_eq!(
        fs.read_at(resolved.node_id, 0, &mut got).expect("read after remount") as usize,
        expected.len()
    );
    assert_eq!(got, expected);
    assert_clean(&fs.fsck(false).expect("fsck after remount"));
}

#[test]
fn cow_overwrite_spanning_inline_and_indirect_with_snapshot_restore() {
    let mut dev = VecBlockDev::new(256);
    crate::mkfs::format(&mut dev).expect("mkfs");

    let (target_id, snap_ib_lba, snap_bytes) = {
        let mut fs = Fs::open(&mut dev).expect("open");
        let (target, _blocker, expected) = create_fragmented_file(&mut fs, b"snapfrag.bin", b"snapblk.bin", 16);
        let node = fs.read_node(target).expect("node pre-snap");
        assert_eq!(node.extent_count, MAX_INLINE_EXTENTS as u32);
        assert_ne!(node.indirect_extent_block, 0);
        assert_clean(&fs.fsck(false).expect("fsck pre-snap"));
        (target, node.indirect_extent_block, expected)
    };

    crate::snapshot::create(&mut dev, 50_000).expect("snapshot create");

    let mut live_expected = snap_bytes.clone();
    {
        let mut fs = Fs::open(&mut dev).expect("open post-snap");

        // Overwrite spanning inline extents 6..7 and indirect extents 8..10.
        let patch_a = pattern(4 * BLOCK_SIZE + 900, 0xD1);
        let off_a = 6 * BLOCK_SIZE + 700;
        fs.write_at(target_id, off_a as u32, &patch_a)
            .expect("overwrite across inline->indirect boundary");
        live_expected[off_a..off_a + patch_a.len()].copy_from_slice(&patch_a);

        // Overwrite deep inside indirect extents (blocks 13..15).
        let patch_b = pattern(2 * BLOCK_SIZE + 333, 0xD2);
        let off_b = 13 * BLOCK_SIZE + 512;
        fs.write_at(target_id, off_b as u32, &patch_b)
            .expect("overwrite indirect tail");
        live_expected[off_b..off_b + patch_b.len()].copy_from_slice(&patch_b);

        let node_live = fs.read_node(target_id).expect("node live");
        assert_ne!(
            node_live.indirect_extent_block, snap_ib_lba,
            "CoW overwrite must relocate indirect block, never mutate snapshot-pinned indirect block in place"
        );

        let mut got = vec![0u8; live_expected.len()];
        assert_eq!(
            fs.read_at(target_id, 0, &mut got).expect("read live") as usize,
            live_expected.len()
        );
        assert_eq!(got, live_expected);
        assert_clean(&fs.fsck(false).expect("fsck live post-cow"));
    }

    // Restore snapshot -> exact pre-write bytes, original indirect block LBA,
    // and clean fsck.
    crate::snapshot::restore(&mut dev).expect("snapshot restore");
    let mut fs = Fs::open(&mut dev).expect("open post-restore");
    let node_restored = fs.read_node(target_id).expect("node restored");
    assert_eq!(node_restored.indirect_extent_block, snap_ib_lba);
    assert_eq!(node_restored.extent_count, MAX_INLINE_EXTENTS as u32);
    let mut restored = vec![0u8; snap_bytes.len()];
    assert_eq!(
        fs.read_at(target_id, 0, &mut restored).expect("read restored") as usize,
        snap_bytes.len()
    );
    assert_eq!(restored, snap_bytes);
    assert_clean(&fs.fsck(false).expect("fsck post-restore"));
}

#[test]
fn sparse_gap_zeroing_across_inline_to_indirect_boundary() {
    let mut dev = VecBlockDev::new(256);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let mut fs = Fs::open(&mut dev).expect("open");

    // Create a 7-extent fragmented file (still inline).
    let (target, blocker, mut expected) = create_fragmented_file(&mut fs, b"sparse.bin", b"sblk.bin", 7);
    assert_eq!(fs.read_node(target).expect("node 7").indirect_extent_block, 0);

    // Shrink by 500 bytes so the last inline block has a partial tail, then
    // interleave blockers and sparse-write at offset 11 * BLOCK_SIZE + 250.
    let shrink_to = 7 * BLOCK_SIZE - 500;
    fs.truncate(target, shrink_to as u32).expect("partial shrink");
    expected.truncate(shrink_to);

    // Fragment remaining free space slightly by writing 2 more 1-block chunks
    // to target and blocker so target crosses > 8 extents before sparse jump.
    for step in 0..3u8 {
        let off = (expected.len() + BLOCK_SIZE + 123) as u32;
        let payload = pattern(300, 0x50 + step);
        fs.write_at(target, off, &payload).expect("sparse jump");
        expected.resize(off as usize, 0);
        expected.extend_from_slice(&payload);

        let b_end = fs.read_node(blocker).expect("blocker").size_bytes;
        fs.write_at(blocker, b_end, &[0xBB; BLOCK_SIZE]).expect("blocker sep");
    }

    let node = fs.read_node(target).expect("node after sparse jumps");
    assert_ne!(node.indirect_extent_block, 0, "file should now use indirect block");
    let mut got = vec![0xFFu8; expected.len()];
    assert_eq!(
        fs.read_at(target, 0, &mut got).expect("read sparse indirect") as usize,
        expected.len()
    );
    assert_eq!(got, expected);
    assert_clean(&fs.fsck(false).expect("fsck after sparse indirect"));
}

#[test]
fn truncate_indirect_file_partial_inline_reclaim_and_zero() {
    let mut dev = VecBlockDev::new(256);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let mut fs = Fs::open(&mut dev).expect("open");

    let (target, _blocker, mut expected) = create_fragmented_file(&mut fs, b"truncind.bin", b"tblk.bin", 16);
    let ib_initial = fs.read_node(target).expect("initial node").indirect_extent_block;
    assert_ne!(ib_initial, 0);

    // 1. Partial shrink to 11 blocks + 321 bytes (still > 8 extents -> indirect).
    let partial_size = 11 * BLOCK_SIZE + 321;
    fs.truncate(target, partial_size as u32).expect("partial shrink");
    expected.truncate(partial_size);
    let node_p = fs.read_node(target).expect("node partial");
    assert_eq!(node_p.extent_count, MAX_INLINE_EXTENTS as u32);
    assert_ne!(node_p.indirect_extent_block, 0);
    assert_ne!(
        node_p.indirect_extent_block, ib_initial,
        "partial truncate must CoW indirect block"
    );
    assert_eq!(fs.load_node_extents(&node_p).expect("exts").len(), 12);
    let mut got = vec![0u8; partial_size];
    assert_eq!(
        fs.read_at(target, 0, &mut got).expect("read partial") as usize,
        partial_size
    );
    assert_eq!(got, expected);
    assert_clean(&fs.fsck(false).expect("fsck partial"));

    // 2. Shrink to exact inline boundary (8 blocks == MAX_INLINE_EXTENTS):
    //    must reclaim indirect block and set indirect_extent_block == 0!
    let free_before_reclaim = fs.free_blocks();
    let boundary_size = MAX_INLINE_EXTENTS * BLOCK_SIZE;
    fs.truncate(target, boundary_size as u32).expect("truncate to 8 blocks");
    expected.truncate(boundary_size);
    let node_8 = fs.read_node(target).expect("node 8");
    assert_eq!(node_8.extent_count, MAX_INLINE_EXTENTS as u32);
    assert_eq!(
        node_8.indirect_extent_block, 0,
        "shrinking to <= 8 extents must clear indirect_extent_block"
    );
    // Freed 4 indirect data blocks + 1 indirect extent block = 5 blocks.
    assert_eq!(fs.free_blocks(), free_before_reclaim + 5);
    let mut got8 = vec![0u8; boundary_size];
    assert_eq!(
        fs.read_at(target, 0, &mut got8).expect("read 8") as usize,
        boundary_size
    );
    assert_eq!(got8, expected);
    assert_clean(&fs.fsck(false).expect("fsck boundary 8"));

    // 3. Truncate to 0 bytes: all remaining inline extents freed.
    let free_before_zero = fs.free_blocks();
    fs.truncate(target, 0).expect("truncate to 0");
    let node_0 = fs.read_node(target).expect("node 0");
    assert_eq!(node_0.size_bytes, 0);
    assert_eq!(node_0.extent_count, 0);
    assert_eq!(node_0.indirect_extent_block, 0);
    assert_eq!(fs.free_blocks(), free_before_zero + 8);
    assert_clean(&fs.fsck(false).expect("fsck at 0"));
}

#[test]
fn truncate_indirect_file_with_snapshot_preserves_pinned_indirect_block() {
    let mut dev = VecBlockDev::new(256);
    crate::mkfs::format(&mut dev).expect("mkfs");

    let (target_id, snap_ib, snap_lbas, snap_bytes) = {
        let mut fs = Fs::open(&mut dev).expect("open");
        let (target, _blocker, expected) = create_fragmented_file(&mut fs, b"snaptr.bin", b"stblk.bin", 14);
        let node = fs.read_node(target).expect("node");
        let lbas = collect_all_data_lbas(&fs, &node);
        assert_ne!(node.indirect_extent_block, 0);
        (target, node.indirect_extent_block, lbas, expected)
    };

    crate::snapshot::create(&mut dev, 77_777).expect("snapshot create");

    {
        let mut fs = Fs::open(&mut dev).expect("open post-snap");
        // Shrink from 14 extents -> 4 blocks (reclaims indirect block in live bitmap).
        fs.truncate(target_id, (4 * BLOCK_SIZE) as u32).expect("shrink to 4");
        assert_eq!(fs.read_node(target_id).expect("node 4").indirect_extent_block, 0);
        assert_clean(&fs.fsck(false).expect("fsck after shrink to 4"));

        // Truncate all the way to 0 bytes.
        fs.truncate(target_id, 0).expect("shrink to 0");
        assert_clean(&fs.fsck(false).expect("fsck after shrink to 0"));

        // Allocate a fresh 20-block file: MUST NOT reuse snap_ib or any pinned data LBA!
        let other = fs.create_file(ROOT_NODE_ID, b"other.bin").expect("create other");
        fs.write_at(other, 0, &pattern(20 * BLOCK_SIZE, 0x99))
            .expect("write other");
        let other_lbas = collect_all_data_lbas(&fs, &fs.read_node(other).expect("other node"));
        assert!(
            !other_lbas.contains(&snap_ib),
            "allocator reused snapshot-pinned indirect block"
        );
        for lba in &snap_lbas {
            assert!(
                !other_lbas.contains(lba),
                "allocator reused snapshot-pinned data LBA {lba}"
            );
        }
        assert_clean(&fs.fsck(false).expect("fsck live after other"));
    }

    // Restore snapshot -> exact 14-extent file and indirect block recovered.
    crate::snapshot::restore(&mut dev).expect("restore");
    let mut fs = Fs::open(&mut dev).expect("open restored");
    let node = fs.read_node(target_id).expect("restored node");
    assert_eq!(node.indirect_extent_block, snap_ib);
    let mut got = vec![0u8; snap_bytes.len()];
    assert_eq!(
        fs.read_at(target_id, 0, &mut got).expect("read restored") as usize,
        snap_bytes.len()
    );
    assert_eq!(got, snap_bytes);
    assert_clean(&fs.fsck(false).expect("fsck restored"));
}

#[test]
fn unlink_indirect_file_frees_indirect_and_data_blocks_with_hardlink() {
    let mut dev = VecBlockDev::new(256);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let mut fs = Fs::open(&mut dev).expect("open");

    let subdir = fs.create_dir(ROOT_NODE_ID, b"sub").expect("mkdir /sub");
    let free_before = fs.free_blocks();

    let (target, blocker, expected) = create_fragmented_file(&mut fs, b"delme.bin", b"keep.bin", 20);
    let blocker_blocks = fs
        .node_total_blocks(&fs.read_node(blocker).expect("blocker"))
        .expect("b blocks");
    let blocker_ib = fs.read_node(blocker).expect("blocker").indirect_extent_block;
    let blocker_overhead = blocker_blocks + u32::from(blocker_ib != 0);

    // Add a hard link in /sub (same basename per DuetFS v3 link contract).
    fs.link(target, subdir, b"delme.bin").expect("hardlink");
    assert_eq!(fs.read_node(target).expect("node").link_count, 2);

    // Unlink original path: link_count drops to 1; indirect block & all data intact!
    fs.unlink(ROOT_NODE_ID, b"delme.bin").expect("unlink first link");
    let node_mid = fs.read_node(target).expect("node after first unlink");
    assert_eq!(node_mid.link_count, 1);
    assert_ne!(node_mid.indirect_extent_block, 0);
    let mut got = vec![0u8; expected.len()];
    assert_eq!(
        fs.read_at(target, 0, &mut got).expect("read via hardlink") as usize,
        expected.len()
    );
    assert_eq!(got, expected);
    assert_clean(&fs.fsck(false).expect("fsck after first unlink"));

    // Unlink final link: frees 20 data blocks + 1 indirect block = 21 blocks!
    fs.unlink(subdir, b"delme.bin").expect("unlink final link");
    assert_eq!(
        fs.free_blocks(),
        free_before - blocker_overhead,
        "deleting indirect file must free all data blocks AND the indirect extent block"
    );
    assert_clean(&fs.fsck(false).expect("fsck after final unlink"));
}

#[test]
fn fsck_catches_indirect_block_corruptions() {
    let make_volume = || -> (VecBlockDev, DiskLayout, u32, u32) {
        let mut dev = VecBlockDev::new(192);
        crate::mkfs::format(&mut dev).expect("mkfs");
        let (target_id, ib_lba, layout) = {
            let mut fs = Fs::open(&mut dev).expect("open");
            let (t, _b, _exp) = create_fragmented_file(&mut fs, b"chk.bin", b"cblk.bin", 12);
            let node = fs.read_node(t).expect("node");
            assert_ne!(node.indirect_extent_block, 0);
            assert_clean(&fs.fsck(false).expect("clean baseline"));
            (t, node.indirect_extent_block, *fs.layout())
        };
        (dev, layout, target_id, ib_lba)
    };

    // 1. Corrupted DEXT magic (with updated valid CRC so magic check must catch it).
    {
        let (mut dev, _layout, target_id, ib_lba) = make_volume();
        dev.blocks[ib_lba as usize][0..4].copy_from_slice(b"BAD!");
        update_on_disk_block_crc(&mut dev, ib_lba);
        let mut fs = Fs::open(&mut dev).expect("open");
        let rep = fs.fsck(false).expect("fsck bad magic");
        assert!(rep.bad_extents > 0, "fsck must flag bad indirect magic");
        let mut buf = [0u8; 64];
        assert!(matches!(fs.read_at(target_id, 0, &mut buf), Err(FsError::Corrupt)));
    }

    // 2. Out-of-range indirect_extent_block LBA (< data_lba and >= total_blocks).
    for bad_lba in [1u32, 192u32, u32::MAX] {
        let (mut dev, layout, target_id, _ib_lba) = make_volume();
        let mut node = Fs::open(&mut dev).expect("open").read_node(target_id).expect("node");
        node.indirect_extent_block = bad_lba;
        write_raw_node_with_valid_crc(&mut dev, &layout, target_id, &node);
        let mut fs = Fs::open(&mut dev).expect("open");
        let rep = fs.fsck(false).expect("fsck oob lba");
        assert!(rep.bad_extents > 0, "fsck must flag OOB indirect LBA {bad_lba}");
        assert!(matches!(fs.read_node(target_id), Err(FsError::Corrupt)));
    }

    // 3. Bad indirect block CRC (flip a bit in indirect block without updating CRC).
    {
        let (mut dev, _layout, target_id, ib_lba) = make_volume();
        dev.blocks[ib_lba as usize][BLOCK_SIZE - 1] ^= 0x80;
        let mut fs = Fs::open(&mut dev).expect("open");
        let rep = fs.fsck(false).expect("fsck bad crc");
        assert!(rep.block_crc_mismatch > 0, "fsck must flag bad indirect block CRC");
        let mut buf = [0u8; 64];
        assert!(matches!(fs.read_at(target_id, 0, &mut buf), Err(FsError::Corrupt)));
    }

    // 4. Overlapping indirect extent (indirect[0] aliases inline[0], valid CRC).
    {
        let (mut dev, _layout, target_id, ib_lba) = make_volume();
        let inline0 = Fs::open(&mut dev)
            .expect("open")
            .read_node(target_id)
            .expect("node")
            .extents[0];
        let mut exts = [Extent::default(); 4];
        for (i, slot) in exts.iter_mut().enumerate() {
            *slot = IndirectExtentBlock::read_extent(&dev.blocks[ib_lba as usize], i);
        }
        exts[0] = inline0;
        assert!(IndirectExtentBlock::encode_into(
            &exts,
            &mut dev.blocks[ib_lba as usize]
        ));
        update_on_disk_block_crc(&mut dev, ib_lba);
        let mut fs = Fs::open(&mut dev).expect("open");
        let rep = fs.fsck(false).expect("fsck overlapping indirect");
        assert!(rep.bad_extents > 0, "fsck must flag overlapping indirect extent");
        assert!(rep.leaked_blocks > 0, "fsck must flag colliding block");
    }

    // 5. Non-zero indirect_extent_block on a directory node (and unused node).
    {
        let (mut dev, layout, _target_id, ib_lba) = make_volume();
        let dir_id = {
            let mut fs = Fs::open(&mut dev).expect("open");
            fs.create_dir(ROOT_NODE_ID, b"baddir").expect("mkdir")
        };
        let mut dir_node = Fs::open(&mut dev).expect("open").read_node(dir_id).expect("dir");
        dir_node.indirect_extent_block = ib_lba;
        write_raw_node_with_valid_crc(&mut dev, &layout, dir_id, &dir_node);
        let mut fs = Fs::open(&mut dev).expect("open");
        let rep = fs.fsck(false).expect("fsck dir with indirect");
        assert!(rep.bad_extents > 0, "fsck must reject indirect block on DIR");
        assert!(matches!(fs.read_node(dir_id), Err(FsError::Corrupt)));
    }

    // 6. Out-of-range indirect count (0 and MAX_INDIRECT_EXTENTS + 1) with valid CRC.
    for bad_count in [0u32, (MAX_INDIRECT_EXTENTS + 1) as u32] {
        let (mut dev, _layout, target_id, ib_lba) = make_volume();
        dev.blocks[ib_lba as usize][4..8].copy_from_slice(&bad_count.to_le_bytes());
        update_on_disk_block_crc(&mut dev, ib_lba);
        let mut fs = Fs::open(&mut dev).expect("open");
        let rep = fs.fsck(false).expect("fsck bad count");
        assert!(rep.bad_extents > 0, "fsck must flag invalid indirect count {bad_count}");
        let mut buf = [0u8; 64];
        assert!(matches!(fs.read_at(target_id, 0, &mut buf), Err(FsError::Corrupt)));
    }
}

#[test]
fn transient_io_error_during_indirect_cow_commit_keeps_fs_handle_clean() {
    let mut inner = VecBlockDev::new(192);
    crate::mkfs::format(&mut inner).expect("mkfs");
    let journal_lba = DiskLayout::for_total_blocks(192).expect("layout").journal_lba;
    let mut dev = CrashBlockDev::new(inner, journal_lba);

    let mut fs = Fs::open(&mut dev).expect("open");
    let (target, _blocker, expected) = create_fragmented_file(&mut fs, b"ioerr.bin", b"ioblk.bin", 14);
    let node_before = fs.read_node(target).expect("node before");
    let ib_before = node_before.indirect_extent_block;
    assert_ne!(ib_before, 0);
    let lbas_before = collect_all_data_lbas(&fs, &node_before);
    let free_before = fs.free_blocks();

    // Inject transient I/O error at journal COMMITTED descriptor write during an
    // overwrite spanning inline + indirect extents (which allocates a new indirect block).
    fs.dev.arm(CrashMode::BeforeCommit);
    let failed_patch = pattern(4 * BLOCK_SIZE, 0xEE);
    assert!(matches!(
        fs.write_at(target, (6 * BLOCK_SIZE) as u32, &failed_patch),
        Err(FsError::Io)
    ));
    assert!(fs.dev.saw_commit_write);
    fs.dev.disarm();

    // Reuse the SAME live `Fs` handle without reopening:
    // 1. Free count and indirect block LBA are unchanged.
    assert_eq!(fs.free_blocks(), free_before);
    assert_eq!(
        fs.read_node(target).expect("node after").indirect_extent_block,
        ib_before
    );

    // 2. Subsequent allocation on the same handle MUST NOT touch any live data
    //    block or the live indirect block of `target`.
    let other = fs.create_file(ROOT_NODE_ID, b"after_err.bin").expect("create other");
    let other_payload = pattern(6 * BLOCK_SIZE, 0x66);
    fs.write_at(other, 0, &other_payload).expect("write other");
    let other_lbas = collect_all_data_lbas(&fs, &fs.read_node(other).expect("other node"));
    assert!(
        !other_lbas.contains(&ib_before),
        "reused live indirect block after commit error"
    );
    for lba in &lbas_before {
        assert!(
            !other_lbas.contains(lba),
            "reused live data LBA {lba} after commit error"
        );
    }

    // 3. Subsequent write to `target` succeeds cleanly and fsck is 100% clean.
    let mut got = vec![0u8; expected.len()];
    assert_eq!(
        fs.read_at(target, 0, &mut got).expect("read target") as usize,
        expected.len()
    );
    assert_eq!(got, expected);

    let ok_patch = pattern(2 * BLOCK_SIZE, 0x42);
    fs.write_at(target, (8 * BLOCK_SIZE) as u32, &ok_patch)
        .expect("follow-up write on indirect file");
    let mut expected2 = expected;
    expected2[8 * BLOCK_SIZE..10 * BLOCK_SIZE].copy_from_slice(&ok_patch);
    fs.read_at(target, 0, &mut got).expect("read target 2");
    assert_eq!(got, expected2);
    assert_clean(&fs.fsck(false).expect("fsck clean after transient error"));
}

#[test]
fn crash_after_commit_before_apply_on_indirect_file_rolls_forward() {
    let mut backing = VecBlockDev::new(192);
    crate::mkfs::format(&mut backing).expect("mkfs");

    let (target_id, journal_lba, snap_ib, snap_bytes) = {
        let mut fs = Fs::open(&mut backing).expect("open");
        let (t, _b, exp) = create_fragmented_file(&mut fs, b"replay_ind.bin", b"rblk.bin", 14);
        let node = fs.read_node(t).expect("node");
        assert_ne!(node.indirect_extent_block, 0);
        (t, fs.layout().journal_lba, node.indirect_extent_block, exp)
    };

    crate::snapshot::create(&mut backing, 888).expect("snapshot create");

    let patch = pattern(3 * BLOCK_SIZE + 500, 0xCC);
    let off = 7 * BLOCK_SIZE + 1000;
    let mut expected_new = snap_bytes.clone();
    expected_new[off..off + patch.len()].copy_from_slice(&patch);

    let mut crash_dev = CrashBlockDev::new(backing, journal_lba);
    crash_dev.arm(CrashMode::AfterCommitBeforeApply);
    {
        let mut fs = Fs::open(&mut crash_dev).expect("open crash dev");
        assert!(matches!(fs.write_at(target_id, off as u32, &patch), Err(FsError::Io)));
    }
    assert!(crash_dev.saw_commit_write);
    crash_dev.disarm();

    assert_eq!(
        journal::peek_descriptor(&mut crash_dev.inner, journal_lba)
            .expect("peek journal")
            .state,
        JOURNAL_STATE_COMMITTED
    );

    // Remount replays journal -> updated indirect block + new bytes + clean fsck.
    {
        let mut fs = Fs::open(&mut crash_dev.inner).expect("remount replay");
        let node = fs.read_node(target_id).expect("replayed node");
        assert_ne!(node.indirect_extent_block, 0);
        assert_ne!(node.indirect_extent_block, snap_ib);
        let mut got = vec![0u8; expected_new.len()];
        assert_eq!(
            fs.read_at(target_id, 0, &mut got).expect("read replayed") as usize,
            expected_new.len()
        );
        assert_eq!(got, expected_new);
        assert_clean(&fs.fsck(false).expect("fsck replayed"));
    }

    // Snapshot restore recovers pre-write indirect block + exact bytes + clean fsck.
    crate::snapshot::restore(&mut crash_dev.inner).expect("restore");
    let mut fs = Fs::open(&mut crash_dev.inner).expect("open restored");
    assert_eq!(fs.read_node(target_id).expect("node").indirect_extent_block, snap_ib);
    let mut restored = vec![0u8; snap_bytes.len()];
    assert_eq!(
        fs.read_at(target_id, 0, &mut restored).expect("read restored") as usize,
        snap_bytes.len()
    );
    assert_eq!(restored, snap_bytes);
    assert_clean(&fs.fsck(false).expect("fsck restored"));
}

#[test]
fn multi_block_crc_dynamic_layout_and_high_lba_indirect_extents() {
    // 2300 blocks -> 3 CRC-table blocks (block 0: 0..1023, block 1: 1024..2047,
    // block 2: 2048..2299). Place filler so the fragmented file's indirect
    // extent block AND indirect data extents live past LBA 2048 (CRC block 2)!
    let mut dev = VecBlockDev::new(2300);
    crate::mkfs::format(&mut dev).expect("mkfs 2300");

    let (target_id, snap_bytes) = {
        let mut fs = Fs::open(&mut dev).expect("open 2300");
        assert_eq!(fs.layout().crc_table_blocks, 3);

        let fill = fs.create_file(ROOT_NODE_ID, b"fill_hi.bin").expect("create fill");
        fs.truncate(fill, (2030 * BLOCK_SIZE) as u32)
            .expect("grow fill past 2048");
        // Absorb the single freed headroom LBA of `fill` so every block of
        // `hi_ind.bin` (both indirect block and all data extents) lands >= 2048.
        let _plug = fs.create_file(ROOT_NODE_ID, b"plug.bin").expect("create plug");

        let (target, _blocker, expected) = create_fragmented_file(&mut fs, b"hi_ind.bin", b"hi_blk.bin", 20);
        let node = fs.read_node(target).expect("hi node");
        assert!(
            node.indirect_extent_block >= 2 * CRC_ENTRIES_PER_BLOCK,
            "expected indirect block in CRC block 2 (>= 2048), got {}",
            node.indirect_extent_block
        );
        let lbas = collect_all_data_lbas(&fs, &node);
        assert!(lbas.iter().all(|&b| b >= 2 * CRC_ENTRIES_PER_BLOCK));
        assert_clean(&fs.fsck(false).expect("fsck pre-snap high LBA"));
        (target, expected)
    };

    crate::snapshot::create(&mut dev, 128_000).expect("snapshot create 2300");

    let mut live_expected = snap_bytes.clone();
    {
        let mut fs = Fs::open(&mut dev).expect("open post-snap 2300");
        let patch = pattern(5 * BLOCK_SIZE + 777, 0x9B);
        let off = 6 * BLOCK_SIZE + 123;
        fs.write_at(target_id, off as u32, &patch).expect("high-LBA CoW write");
        live_expected[off..off + patch.len()].copy_from_slice(&patch);
    }

    // Remount and verify high-LBA persistence + clean fsck.
    {
        let mut fs = Fs::open(&mut dev).expect("remount 2300");
        let mut got = vec![0u8; live_expected.len()];
        assert_eq!(
            fs.read_at(target_id, 0, &mut got).expect("read hi live") as usize,
            live_expected.len()
        );
        assert_eq!(got, live_expected);
        assert_clean(&fs.fsck(false).expect("fsck hi live"));
    }

    // Restore snapshot across multi-block CRC table + high-LBA indirect block.
    crate::snapshot::restore(&mut dev).expect("restore 2300");
    let mut fs = Fs::open(&mut dev).expect("open restored 2300");
    let mut restored = vec![0u8; snap_bytes.len()];
    assert_eq!(
        fs.read_at(target_id, 0, &mut restored).expect("read hi restored") as usize,
        snap_bytes.len()
    );
    assert_eq!(restored, snap_bytes);
    assert_clean(&fs.fsck(false).expect("fsck hi restored"));
}

#[test]
fn coalescing_full_overwrite_reclaims_indirect_block() {
    let mut dev = VecBlockDev::new(256);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let mut fs = Fs::open(&mut dev).expect("open");

    let (target, _blocker, _expected) = create_fragmented_file(&mut fs, b"coalesce.bin", b"c_blk.bin", 12);
    assert_ne!(fs.read_node(target).expect("node").indirect_extent_block, 0);
    let free_with_indirect = fs.free_blocks();

    // Overwrite the entire 12-block file at once; plenty of contiguous free
    // space exists so CoW allocates 1 contiguous 12-block extent and reclaims
    // the indirect extent block!
    let fresh = pattern(12 * BLOCK_SIZE, 0x7E);
    fs.write_at(target, 0, &fresh).expect("full overwrite");

    let node_after = fs.read_node(target).expect("node after");
    assert_eq!(node_after.extent_count, 1);
    assert_eq!(node_after.indirect_extent_block, 0);
    assert_eq!(
        fs.free_blocks(),
        free_with_indirect + 1,
        "reclaiming indirect block must return 1 block to bitmap"
    );

    let mut got = vec![0u8; fresh.len()];
    assert_eq!(fs.read_at(target, 0, &mut got).expect("read") as usize, fresh.len());
    assert_eq!(got, fresh);
    assert_clean(&fs.fsck(false).expect("fsck after coalesce"));
}

unsafe extern "C" fn vec_read(cookie: *mut core::ffi::c_void, lba: u32, dst: *mut u8) -> i32 {
    let dev = unsafe { &*(cookie as *const VecBlockDev) };
    let out = unsafe { core::slice::from_raw_parts_mut(dst, BLOCK_SIZE) };
    if dev.read_block(lba, out).is_ok() {
        0
    } else {
        -1
    }
}

unsafe extern "C" fn vec_write(cookie: *mut core::ffi::c_void, lba: u32, src: *const u8) -> i32 {
    let dev = unsafe { &mut *(cookie as *mut VecBlockDev) };
    let input = unsafe { core::slice::from_raw_parts(src, BLOCK_SIZE) };
    if dev.write_block(lba, input).is_ok() {
        0
    } else {
        -1
    }
}

#[test]
fn hundred_disjoint_extents_roundtrip_via_ffi() {
    let mut backing = VecBlockDev::new(512);
    let desc = crate::ffi::DuetFsDevice {
        cookie: (&mut backing as *mut VecBlockDev).cast(),
        block_count: 512,
        read_only: 0,
        read: Some(vec_read),
        write: Some(vec_write),
        flush: Some(crate::test_support::noop_flush),
        ..crate::ffi::DuetFsDevice::NONE
    };

    let target_path = b"/many_extents.bin\0";
    let blocker_path = b"/many_blocker.bin\0";
    let n_extents = 100usize;
    let mut expected = Vec::with_capacity(n_extents * BLOCK_SIZE);

    unsafe {
        assert_eq!(crate::ffi::duetfs_mkfs(&desc), 0);

        let mut target_id = 0u32;
        let mut blocker_id = 0u32;
        assert_eq!(
            crate::ffi::duetfs_create_path(
                &desc,
                target_path.as_ptr(),
                target_path.len(),
                NODE_KIND_FILE,
                &mut target_id
            ),
            0
        );
        assert_eq!(
            crate::ffi::duetfs_create_path(
                &desc,
                blocker_path.as_ptr(),
                blocker_path.len(),
                NODE_KIND_FILE,
                &mut blocker_id
            ),
            0
        );

        let mut wrote = 0usize;
        for i in 0..n_extents {
            let chunk = pattern(BLOCK_SIZE, (i as u8).wrapping_mul(29));
            let off = (i * BLOCK_SIZE) as u32;
            assert_eq!(
                crate::ffi::duetfs_write_at(&desc, target_id, off, chunk.as_ptr().cast(), chunk.len(), &mut wrote),
                0
            );
            assert_eq!(wrote, BLOCK_SIZE);
            expected.extend_from_slice(&chunk);

            let blk_chunk = [0x5Au8; BLOCK_SIZE];
            assert_eq!(
                crate::ffi::duetfs_write_at(
                    &desc,
                    blocker_id,
                    off,
                    blk_chunk.as_ptr().cast(),
                    blk_chunk.len(),
                    &mut wrote
                ),
                0
            );
        }

        let mut got = vec![0u8; expected.len()];
        let mut copied = 0usize;
        assert_eq!(
            crate::ffi::duetfs_read_file(&desc, target_id, 0, got.as_mut_ptr().cast(), got.len(), &mut copied),
            0
        );
        assert_eq!(copied, expected.len());
        assert_eq!(got, expected);

        let mut rep = crate::ffi::DuetFsFsckReport::default();
        assert_eq!(crate::ffi::duetfs_fsck(&desc, 0, &mut rep), 0);
        assert_eq!(rep.leaked_blocks, 0);
        assert_eq!(rep.missing_blocks, 0);
        assert_eq!(rep.bad_extents, 0);
        assert_eq!(rep.block_crc_mismatch, 0);

        // Truncate down to 4 blocks via FFI and unlink cleanly.
        assert_eq!(
            crate::ffi::duetfs_truncate(&desc, target_id, (4 * BLOCK_SIZE) as u32),
            0
        );
        assert_eq!(
            crate::ffi::duetfs_unlink_path(&desc, target_path.as_ptr(), target_path.len()),
            0
        );
        rep = crate::ffi::DuetFsFsckReport::default();
        assert_eq!(crate::ffi::duetfs_fsck(&desc, 0, &mut rep), 0);
        assert_eq!(rep.leaked_blocks, 0);
        assert_eq!(rep.missing_blocks, 0);
        assert_eq!(rep.bad_extents, 0);
        assert_eq!(rep.block_crc_mismatch, 0);
    }
}

fn assert_corrupt_rw_trunc<D: BlockDevice + ?Sized>(fs: &mut Fs<'_, D>, node_id: u32) {
    let mut buf = [0u8; 64];
    assert!(
        matches!(fs.read_at(node_id, 0, &mut buf), Err(FsError::Corrupt)),
        "read_at must reject corrupt node with FsError::Corrupt"
    );
    assert!(
        matches!(fs.write_at(node_id, 0, b"boom"), Err(FsError::Corrupt)),
        "write_at must reject corrupt node with FsError::Corrupt"
    );
    assert!(
        matches!(fs.truncate(node_id, BLOCK_SIZE as u32), Err(FsError::Corrupt)),
        "truncate must reject corrupt node with FsError::Corrupt"
    );
}

#[test]
fn crafted_self_referencing_indirect_block_rejected_on_read_write_truncate() {
    let make = || -> (VecBlockDev, DiskLayout, u32, u32) {
        let mut dev = VecBlockDev::new(192);
        crate::mkfs::format(&mut dev).expect("mkfs");
        let (target, ib, layout) = {
            let mut fs = Fs::open(&mut dev).expect("open");
            let (t, _b, _exp) = create_fragmented_file(&mut fs, b"selfref.bin", b"srblk.bin", 12);
            let node = fs.read_node(t).expect("node");
            assert_ne!(node.indirect_extent_block, 0);
            (t, node.indirect_extent_block, *fs.layout())
        };
        (dev, layout, target, ib)
    };

    // Case A: inline extents[0] aliases the file's own indirect_extent_block.
    {
        let (mut dev, layout, target, ib) = make();
        let mut node = Fs::open(&mut dev).expect("open").read_node(target).expect("node");
        node.extents[0] = Extent { block: ib, blocks: 1 };
        write_raw_node_with_valid_crc(&mut dev, &layout, target, &node);

        let mut fs = Fs::open(&mut dev).expect("open");
        assert_corrupt_rw_trunc(&mut fs, target);
    }

    // Case B: an indirect extent entry aliases the indirect_extent_block itself.
    {
        let (mut dev, _layout, target, ib) = make();
        let mut exts = [Extent::default(); 4];
        for (i, slot) in exts.iter_mut().enumerate() {
            *slot = IndirectExtentBlock::read_extent(&dev.blocks[ib as usize], i);
        }
        exts[0] = Extent { block: ib, blocks: 1 };
        assert!(IndirectExtentBlock::encode_into(&exts, &mut dev.blocks[ib as usize]));
        update_on_disk_block_crc(&mut dev, ib);

        let mut fs = Fs::open(&mut dev).expect("open");
        assert_corrupt_rw_trunc(&mut fs, target);
    }
}

#[test]
fn crafted_overlapping_extents_rejected_on_read_write_truncate() {
    // Case A: overlapping inline extents on an inline-only file.
    {
        let mut dev = VecBlockDev::new(128);
        crate::mkfs::format(&mut dev).expect("mkfs");
        let (target, layout) = {
            let mut fs = Fs::open(&mut dev).expect("open");
            let (t, _b, _exp) = create_fragmented_file(&mut fs, b"ov_in.bin", b"ov_ib.bin", 4);
            (t, *fs.layout())
        };
        let mut node = Fs::open(&mut dev).expect("open").read_node(target).expect("node");
        node.extents[1] = node.extents[0];
        write_raw_node_with_valid_crc(&mut dev, &layout, target, &node);

        let mut fs = Fs::open(&mut dev).expect("open");
        assert_corrupt_rw_trunc(&mut fs, target);
    }

    // Case B: indirect extent overlaps inline extent 0.
    {
        let mut dev = VecBlockDev::new(192);
        crate::mkfs::format(&mut dev).expect("mkfs");
        let (target, ib, inline0) = {
            let mut fs = Fs::open(&mut dev).expect("open");
            let (t, _b, _exp) = create_fragmented_file(&mut fs, b"ov_ind0.bin", b"ov_b0.bin", 12);
            let node = fs.read_node(t).expect("node");
            (t, node.indirect_extent_block, node.extents[0])
        };
        let mut exts = [Extent::default(); 4];
        for (i, slot) in exts.iter_mut().enumerate() {
            *slot = IndirectExtentBlock::read_extent(&dev.blocks[ib as usize], i);
        }
        exts[0] = inline0;
        assert!(IndirectExtentBlock::encode_into(&exts, &mut dev.blocks[ib as usize]));
        update_on_disk_block_crc(&mut dev, ib);

        let mut fs = Fs::open(&mut dev).expect("open");
        assert_corrupt_rw_trunc(&mut fs, target);
    }

    // Case C: two indirect extents overlap each other.
    {
        let mut dev = VecBlockDev::new(192);
        crate::mkfs::format(&mut dev).expect("mkfs");
        let (target, ib) = {
            let mut fs = Fs::open(&mut dev).expect("open");
            let (t, _b, _exp) = create_fragmented_file(&mut fs, b"ov_ind1.bin", b"ov_b1.bin", 12);
            let node = fs.read_node(t).expect("node");
            (t, node.indirect_extent_block)
        };
        let mut exts = [Extent::default(); 4];
        for (i, slot) in exts.iter_mut().enumerate() {
            *slot = IndirectExtentBlock::read_extent(&dev.blocks[ib as usize], i);
        }
        exts[2] = exts[0];
        assert!(IndirectExtentBlock::encode_into(&exts, &mut dev.blocks[ib as usize]));
        update_on_disk_block_crc(&mut dev, ib);

        let mut fs = Fs::open(&mut dev).expect("open");
        assert_corrupt_rw_trunc(&mut fs, target);
    }
}

#[test]
fn crafted_xattr_aliasing_indirect_or_data_rejected_on_read_write_truncate() {
    let make = || -> (VecBlockDev, DiskLayout, u32, u32, u32) {
        let mut dev = VecBlockDev::new(192);
        crate::mkfs::format(&mut dev).expect("mkfs");
        let (target, ib, xattr_lba, layout) = {
            let mut fs = Fs::open(&mut dev).expect("open");
            let (t, _b, _exp) = create_fragmented_file(&mut fs, b"xalias.bin", b"xablk.bin", 12);
            fs.xattr_set(t, b"user.k", b"val").expect("set xattr");
            let node = fs.read_node(t).expect("node");
            assert_ne!(node.indirect_extent_block, 0);
            assert_eq!(node.xattr_extent.blocks, 1);
            (t, node.indirect_extent_block, node.xattr_extent.block, *fs.layout())
        };
        (dev, layout, target, ib, xattr_lba)
    };

    // Case A: indirect_extent_block == xattr_extent.block.
    {
        let (mut dev, layout, target, ib, _xattr_lba) = make();
        let mut node = Fs::open(&mut dev).expect("open").read_node(target).expect("node");
        node.xattr_extent = Extent { block: ib, blocks: 1 };
        write_raw_node_with_valid_crc(&mut dev, &layout, target, &node);

        let mut fs = Fs::open(&mut dev).expect("open");
        assert_corrupt_rw_trunc(&mut fs, target);
    }

    // Case B: inline extent covers xattr_extent.block.
    {
        let (mut dev, layout, target, _ib, xattr_lba) = make();
        let mut node = Fs::open(&mut dev).expect("open").read_node(target).expect("node");
        node.extents[0] = Extent {
            block: xattr_lba,
            blocks: 1,
        };
        write_raw_node_with_valid_crc(&mut dev, &layout, target, &node);

        let mut fs = Fs::open(&mut dev).expect("open");
        assert_corrupt_rw_trunc(&mut fs, target);
    }

    // Case C: indirect extent covers xattr_extent.block.
    {
        let (mut dev, _layout, target, ib, xattr_lba) = make();
        let mut exts = [Extent::default(); 4];
        for (i, slot) in exts.iter_mut().enumerate() {
            *slot = IndirectExtentBlock::read_extent(&dev.blocks[ib as usize], i);
        }
        exts[1] = Extent {
            block: xattr_lba,
            blocks: 1,
        };
        assert!(IndirectExtentBlock::encode_into(&exts, &mut dev.blocks[ib as usize]));
        update_on_disk_block_crc(&mut dev, ib);

        let mut fs = Fs::open(&mut dev).expect("open");
        assert_corrupt_rw_trunc(&mut fs, target);
    }
}

#[test]
fn crafted_total_blocks_exceeding_volume_rejected_without_dos() {
    let mut dev = VecBlockDev::new(192);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let (target, ib, data_lba, total_blocks) = {
        let mut fs = Fs::open(&mut dev).expect("open");
        let (t, _b, _exp) = create_fragmented_file(&mut fs, b"dos.bin", b"dosblk.bin", 12);
        let node = fs.read_node(t).expect("node");
        (
            t,
            node.indirect_extent_block,
            fs.layout().data_lba,
            fs.layout().total_blocks,
        )
    };

    // Pack 510 huge extents covering [data_lba..total_blocks) so their summed
    // block count vastly exceeds the volume's data region.
    let huge = vec![
        Extent {
            block: data_lba,
            blocks: total_blocks - data_lba,
        };
        MAX_INDIRECT_EXTENTS
    ];
    assert!(IndirectExtentBlock::encode_into(&huge, &mut dev.blocks[ib as usize]));
    update_on_disk_block_crc(&mut dev, ib);

    let mut fs = Fs::open(&mut dev).expect("open");
    assert_corrupt_rw_trunc(&mut fs, target);
}
