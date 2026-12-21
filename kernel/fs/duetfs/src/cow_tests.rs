// Hosted tests for journaled Copy-on-Write file-data writes, snapshot
// preservation, crash/power-loss atomicity, extent-budget preservation,
// multi-CRC-block journal splitting, and truncate/sparse-gap CoW.

use alloc::vec;
use alloc::vec::Vec;

use crate::block_dev::{BlockDevice, BlockError, BlockResult};
use crate::format::{
    BLOCK_SIZE, CRC_ENTRIES_PER_BLOCK, JOURNAL_STATE_COMMITTED, MAX_INLINE_EXTENTS, NODE_KIND_FILE, ROOT_NODE_ID,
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
        .map(|i| (i as u8).wrapping_mul(37).wrapping_add(seed))
        .collect()
}

fn collect_node_lbas(node: &crate::format::Node) -> Vec<u32> {
    let mut out = Vec::new();
    for e in &node.extents[..(node.extent_count as usize).min(MAX_INLINE_EXTENTS)] {
        for k in 0..e.blocks {
            out.push(e.block + k);
        }
    }
    out
}

/// Block device wrapper that injects a simulated power loss around the
/// journal descriptor COMMITTED write.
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
    /// Fail right when the journal descriptor attempts to write state == COMMITTED
    /// (after all new CoW data blocks and journal payload slots were staged).
    BeforeCommit,
    /// Allow the COMMITTED descriptor write to persist, then fail immediately on
    /// the very first apply write to target metadata blocks.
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
fn cow_overwrites_never_mutate_old_lbas_even_without_snapshot() {
    let mut dev = VecBlockDev::new(128);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let mut fs = Fs::open(&mut dev).expect("open");

    let id = fs.create_file(ROOT_NODE_ID, b"data.bin").expect("create");
    let initial = pattern(4 * BLOCK_SIZE, 0x11);
    fs.write_at(id, 0, &initial).expect("initial write");
    let old_lbas = collect_node_lbas(&fs.read_node(id).expect("read node"));
    assert_eq!(old_lbas.len(), 4);

    // Overwrite block 1 (middle): only block 1 must move to a fresh LBA,
    // never overwriting old_lbas[1] in place.
    let mid_patch = [0xAAu8; BLOCK_SIZE];
    fs.write_at(id, BLOCK_SIZE as u32, &mid_patch).expect("overwrite mid");
    let mid_lbas = collect_node_lbas(&fs.read_node(id).expect("node after mid"));
    assert_eq!(mid_lbas[0], old_lbas[0]);
    assert_ne!(mid_lbas[1], old_lbas[1]);
    assert_eq!(mid_lbas[2], old_lbas[2]);
    assert_eq!(mid_lbas[3], old_lbas[3]);

    // Overwrite block 0 (start) and block 3 (end).
    let start_patch = [0xBBu8; 512];
    fs.write_at(id, 0, &start_patch).expect("overwrite start");
    let after_start = collect_node_lbas(&fs.read_node(id).expect("node after start"));
    assert_ne!(after_start[0], mid_lbas[0]);

    let end_patch = [0xCCu8; 700];
    fs.write_at(id, (3 * BLOCK_SIZE + 100) as u32, &end_patch)
        .expect("overwrite end");
    let after_end = collect_node_lbas(&fs.read_node(id).expect("node after end"));
    assert_ne!(after_end[3], after_start[3]);

    let mut expected = initial;
    expected[BLOCK_SIZE..2 * BLOCK_SIZE].copy_from_slice(&mid_patch);
    expected[0..512].copy_from_slice(&start_patch);
    expected[3 * BLOCK_SIZE + 100..3 * BLOCK_SIZE + 800].copy_from_slice(&end_patch);

    let mut got = vec![0u8; expected.len()];
    assert_eq!(fs.read_at(id, 0, &mut got).expect("read back") as usize, expected.len());
    assert_eq!(got, expected);
    assert_clean(&fs.fsck(false).expect("fsck"));
}

#[test]
fn snapshot_survives_cow_overwrites_at_start_middle_end_and_dir_mutations() {
    let mut dev = VecBlockDev::new(128);
    crate::mkfs::format(&mut dev).expect("mkfs");

    let initial = pattern(6 * BLOCK_SIZE, 0x23);
    let sibling_data = pattern(BLOCK_SIZE, 0x77);
    let target_id = {
        let mut fs = Fs::open(&mut dev).expect("open");
        let id = fs.create_file(ROOT_NODE_ID, b"doc.bin").expect("create doc");
        fs.write_at(id, 0, &initial).expect("write doc");
        let sib = fs.create_file(ROOT_NODE_ID, b"sib.bin").expect("create sib");
        fs.write_at(sib, 0, &sibling_data).expect("write sib");
        assert_clean(&fs.fsck(false).expect("fsck pre-snap"));
        id
    };

    crate::snapshot::create(&mut dev, 1_000_000).expect("snapshot create");

    let mut expected_live = initial.clone();
    {
        let mut fs = Fs::open(&mut dev).expect("open post-snap");
        // Overwrite start (partial), middle (unaligned across block 2->3), and end (partial).
        let p_start = pattern(333, 0xE1);
        fs.write_at(target_id, 0, &p_start).expect("overwrite start");
        expected_live[0..333].copy_from_slice(&p_start);

        let p_mid = pattern(5000, 0xE2);
        let mid_off = 2 * BLOCK_SIZE + 1234;
        fs.write_at(target_id, mid_off as u32, &p_mid).expect("overwrite mid");
        expected_live[mid_off..mid_off + 5000].copy_from_slice(&p_mid);

        let p_end = pattern(900, 0xE3);
        let end_off = 6 * BLOCK_SIZE - 900;
        fs.write_at(target_id, end_off as u32, &p_end).expect("overwrite end");
        expected_live[end_off..end_off + 900].copy_from_slice(&p_end);

        // Also mutate root dir (add new file + unlink pre-snapshot file) to
        // prove snapshot-pinned dir CoW preserves pre-snapshot directory CRC.
        let extra = fs.create_file(ROOT_NODE_ID, b"post.bin").expect("create post");
        fs.write_at(extra, 0, b"post-snapshot-only").expect("write post");
        fs.unlink(ROOT_NODE_ID, b"sib.bin").expect("unlink sib");

        let mut got = vec![0u8; expected_live.len()];
        assert_eq!(
            fs.read_at(target_id, 0, &mut got).expect("read live") as usize,
            expected_live.len()
        );
        assert_eq!(got, expected_live);
        assert_clean(&fs.fsck(false).expect("fsck live post-cow"));
        assert_clean(&fs.fsck(true).expect("fsck repair live post-cow"));
    }

    // Restore snapshot: exact pre-overwrite bytes and directory contents return.
    crate::snapshot::restore(&mut dev).expect("snapshot restore");
    let mut fs = Fs::open(&mut dev).expect("open post-restore");
    assert!(fs.lookup_path(b"/post.bin").is_err());

    let doc = fs.lookup_path(b"/doc.bin").expect("lookup doc");
    assert_eq!(doc.node_id, target_id);
    let mut restored = vec![0u8; initial.len()];
    assert_eq!(
        fs.read_at(doc.node_id, 0, &mut restored).expect("read restored doc") as usize,
        initial.len()
    );
    assert_eq!(restored, initial);

    let sib = fs.lookup_path(b"/sib.bin").expect("lookup restored sib");
    let mut sib_buf = vec![0u8; sibling_data.len()];
    assert_eq!(
        fs.read_at(sib.node_id, 0, &mut sib_buf).expect("read restored sib") as usize,
        sibling_data.len()
    );
    assert_eq!(sib_buf, sibling_data);
    assert_clean(&fs.fsck(false).expect("fsck post-restore"));
}

#[test]
fn crash_before_journal_commit_leaves_original_file_and_fsck_intact() {
    let mut backing = VecBlockDev::new(128);
    crate::mkfs::format(&mut backing).expect("mkfs");
    let initial = pattern(4 * BLOCK_SIZE, 0x41);
    let (file_id, journal_lba) = {
        let mut fs = Fs::open(&mut backing).expect("open");
        let id = fs.create_file(ROOT_NODE_ID, b"atomic.bin").expect("create");
        fs.write_at(id, 0, &initial).expect("write initial");
        (id, fs.layout().journal_lba)
    };

    let mut crash_dev = CrashBlockDev::new(backing, journal_lba);
    crash_dev.arm(CrashMode::BeforeCommit);
    {
        let mut fs = Fs::open(&mut crash_dev).expect("open on crash dev");
        let new_bytes = pattern(3 * BLOCK_SIZE, 0x99);
        assert!(matches!(fs.write_at(file_id, 500, &new_bytes), Err(FsError::Io)));
    }
    assert!(
        crash_dev.saw_commit_write,
        "fault injector must intercept the COMMITTED descriptor write"
    );
    crash_dev.disarm();

    // Remount after simulated power loss before commit: old file is 100% intact.
    let mut fs = Fs::open(&mut crash_dev.inner).expect("remount after crash");
    let mut buf = vec![0u8; initial.len()];
    assert_eq!(
        fs.read_at(file_id, 0, &mut buf).expect("read after crash") as usize,
        initial.len()
    );
    assert_eq!(buf, initial);
    assert_clean(&fs.fsck(false).expect("fsck after pre-commit crash"));
    drop(fs);
    assert_eq!(
        journal::peek_descriptor(&mut crash_dev.inner, journal_lba)
            .expect("peek journal")
            .state,
        0
    );
}

#[test]
fn crash_after_journal_commit_rolls_forward_atomically_and_preserves_snapshot() {
    let mut backing = VecBlockDev::new(128);
    crate::mkfs::format(&mut backing).expect("mkfs");
    let initial = pattern(3 * BLOCK_SIZE, 0x52);
    let (file_id, journal_lba) = {
        let mut fs = Fs::open(&mut backing).expect("open");
        let id = fs.create_file(ROOT_NODE_ID, b"replay.bin").expect("create");
        fs.write_at(id, 0, &initial).expect("write initial");
        (id, fs.layout().journal_lba)
    };

    crate::snapshot::create(&mut backing, 77).expect("snapshot create");

    let patch = pattern(2 * BLOCK_SIZE, 0xA7);
    let mut expected_new = initial.clone();
    expected_new[1024..1024 + patch.len()].copy_from_slice(&patch);

    let mut crash_dev = CrashBlockDev::new(backing, journal_lba);
    crash_dev.arm(CrashMode::AfterCommitBeforeApply);
    {
        let mut fs = Fs::open(&mut crash_dev).expect("open on crash dev");
        assert!(matches!(fs.write_at(file_id, 1024, &patch), Err(FsError::Io)));
    }
    assert!(crash_dev.saw_commit_write);
    crash_dev.disarm();

    // Descriptor is COMMITTED on disk prior to remount.
    assert_eq!(
        journal::peek_descriptor(&mut crash_dev.inner, journal_lba)
            .expect("peek committed")
            .state,
        JOURNAL_STATE_COMMITTED
    );

    // Remount replays the journal atomically -> new file bytes + clean fsck.
    {
        let mut fs = Fs::open(&mut crash_dev.inner).expect("remount replays");
        let mut buf = vec![0u8; expected_new.len()];
        assert_eq!(
            fs.read_at(file_id, 0, &mut buf).expect("read replayed") as usize,
            expected_new.len()
        );
        assert_eq!(buf, expected_new);
        assert_clean(&fs.fsck(false).expect("fsck after replay"));
    }

    // Snapshot still holds the untouched pre-overwrite blocks.
    crate::snapshot::restore(&mut crash_dev.inner).expect("restore after replay");
    let mut fs = Fs::open(&mut crash_dev.inner).expect("open restored");
    let mut restored = vec![0u8; initial.len()];
    assert_eq!(
        fs.read_at(file_id, 0, &mut restored).expect("read restored") as usize,
        initial.len()
    );
    assert_eq!(restored, initial);
    assert_clean(&fs.fsck(false).expect("fsck after restore"));
}

#[test]
fn nospace_mid_cow_leaves_file_bitmap_and_snapshot_untouched() {
    let mut dev = VecBlockDev::new(64);
    crate::mkfs::format(&mut dev).expect("mkfs");

    let initial = pattern(4 * BLOCK_SIZE, 0x33);
    let target_id = {
        let mut fs = Fs::open(&mut dev).expect("open");
        let id = fs.create_file(ROOT_NODE_ID, b"target.bin").expect("create target");
        fs.write_at(id, 0, &initial).expect("write target");

        // Fill almost all remaining data blocks, leaving only 2 free blocks.
        let filler = fs.create_file(ROOT_NODE_ID, b"filler.bin").expect("create filler");
        let free_after_create = fs.free_blocks();
        let fill_blocks = free_after_create - 1; // filler already has 1 headroom block
        let fill_bytes = vec![0x55u8; (fill_blocks as usize) * BLOCK_SIZE];
        fs.write_at(filler, 0, &fill_bytes).expect("fill disk");
        assert!(fs.free_blocks() <= 2);

        let pre_lbas = collect_node_lbas(&fs.read_node(id).expect("node before"));
        let pre_free = fs.free_blocks();

        // Attempting a 4-block CoW overwrite when <= 2 blocks are free MUST fail
        // with NoSpaceData and leave node, data, bitmap, and CRCs untouched.
        let replacement = vec![0xEEu8; 4 * BLOCK_SIZE];
        assert!(matches!(fs.write_at(id, 0, &replacement), Err(FsError::NoSpaceData)));
        assert_eq!(fs.free_blocks(), pre_free);
        assert_eq!(collect_node_lbas(&fs.read_node(id).expect("node after")), pre_lbas);

        let mut got = vec![0u8; initial.len()];
        assert_eq!(
            fs.read_at(id, 0, &mut got).expect("read after nospace") as usize,
            initial.len()
        );
        assert_eq!(got, initial);
        assert_clean(&fs.fsck(false).expect("fsck after nospace"));
        id
    };

    // Now test snapshot-pinned exhaustion: take snapshot, unlink filler (so live
    // bitmap has plenty of free blocks, all pinned by snapshot!), then attempt
    // a 4-block CoW overwrite -> MUST fail with NoSpaceData without touching
    // pinned blocks or corrupting either live FS or snapshot.
    crate::snapshot::create(&mut dev, 55).expect("snapshot create");
    {
        let mut fs = Fs::open(&mut dev).expect("open post-snap");
        fs.unlink(ROOT_NODE_ID, b"filler.bin").expect("unlink filler");
        assert!(
            fs.free_blocks() > 10,
            "live bitmap freed filler, but snapshot pins them"
        );
        let pre_free = fs.free_blocks();
        let replacement = vec![0xDDu8; 4 * BLOCK_SIZE];
        assert!(matches!(
            fs.write_at(target_id, 0, &replacement),
            Err(FsError::NoSpaceData)
        ));
        assert_eq!(fs.free_blocks(), pre_free);
        let mut got = vec![0u8; initial.len()];
        fs.read_at(target_id, 0, &mut got).expect("read target");
        assert_eq!(got, initial);
        assert_clean(&fs.fsck(false).expect("fsck post-pinned-nospace"));
    }

    crate::snapshot::restore(&mut dev).expect("restore");
    let mut fs = Fs::open(&mut dev).expect("open restored");
    let mut got = vec![0u8; initial.len()];
    fs.read_at(target_id, 0, &mut got).expect("read restored target");
    assert_eq!(got, initial);
    assert_clean(&fs.fsck(false).expect("fsck restored"));
}

#[test]
fn repeated_random_overwrites_never_exhaust_extents_or_leak_blocks() {
    let mut dev = VecBlockDev::new(128);
    crate::mkfs::format(&mut dev).expect("mkfs");

    let file_blocks = 16usize;
    let file_len = file_blocks * BLOCK_SIZE;
    let mut reference = pattern(file_len, 0x05);
    let file_id = {
        let mut fs = Fs::open(&mut dev).expect("open");
        let id = fs.create_file(ROOT_NODE_ID, b"rand.bin").expect("create");
        fs.write_at(id, 0, &reference).expect("write initial");

        // 200 deterministic pseudo-random overwrites across start, middle, end,
        // and cross-block offsets.
        let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
        for step in 0u32..200 {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let len = match (rng >> 32) % 4 {
                0 => 37,
                1 => 1500,
                2 => BLOCK_SIZE,
                _ => BLOCK_SIZE + 777,
            };
            let max_off = file_len - len;
            let off = ((rng >> 16) as usize) % (max_off + 1);
            let payload = pattern(len, (step as u8).wrapping_mul(13));
            fs.write_at(id, off as u32, &payload).expect("random overwrite");
            reference[off..off + len].copy_from_slice(&payload);

            let node = fs.read_node(id).expect("read node");
            assert!(
                (node.extent_count as usize) <= MAX_INLINE_EXTENTS,
                "step {step}: extent_count {} exceeded MAX_INLINE_EXTENTS",
                node.extent_count
            );
            assert_eq!(fs.node_total_blocks(&node).expect("total blocks"), file_blocks as u32);
        }

        let mut got = vec![0u8; file_len];
        assert_eq!(fs.read_at(id, 0, &mut got).expect("read back") as usize, file_len);
        assert_eq!(got, reference);
        assert_clean(&fs.fsck(false).expect("fsck after 200 random overwrites"));
        id
    };

    // Now take a snapshot and run 100 more random overwrites while the
    // snapshot pins all 16 pre-snapshot blocks.
    let snap_reference = reference.clone();
    crate::snapshot::create(&mut dev, 2000).expect("snapshot create");
    {
        let mut fs = Fs::open(&mut dev).expect("open post-snap");
        let mut rng: u64 = 0xD1B5_4A32_D192_ED03;
        for step in 0u32..100 {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
            let len = match (rng >> 40) % 3 {
                0 => 128,
                1 => BLOCK_SIZE,
                _ => BLOCK_SIZE + 512,
            };
            let max_off = file_len - len;
            let off = ((rng >> 20) as usize) % (max_off + 1);
            let payload = pattern(len, (step as u8).wrapping_add(0x80));
            fs.write_at(file_id, off as u32, &payload)
                .expect("snap random overwrite");
            reference[off..off + len].copy_from_slice(&payload);

            let node = fs.read_node(file_id).expect("read node");
            assert!((node.extent_count as usize) <= MAX_INLINE_EXTENTS);
        }
        let mut got = vec![0u8; file_len];
        fs.read_at(file_id, 0, &mut got).expect("read live");
        assert_eq!(got, reference);
        assert_clean(&fs.fsck(false).expect("fsck live after snap random writes"));
    }

    crate::snapshot::restore(&mut dev).expect("restore");
    let mut fs = Fs::open(&mut dev).expect("open restored");
    let mut restored = vec![0u8; file_len];
    fs.read_at(file_id, 0, &mut restored).expect("read restored");
    assert_eq!(restored, snap_reference);
    assert_clean(&fs.fsck(false).expect("fsck restored"));
}

#[test]
fn tight_space_side_compaction_succeeds_when_large_extent_cannot_cow_whole() {
    // Construct a file with 8 extents where extent 0 is 20 blocks wide and
    // extents 1..7 are seven 1-block extents separated by blocker files,
    // leaving only 8 free blocks on the volume — too few to CoW the 20-block
    // extent whole, but plenty to side-compact 3 small extents + 1 CoW block.
    let mut dev = VecBlockDev::new(96);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let mut fs = Fs::open(&mut dev).expect("open");

    let target = fs
        .create_file(ROOT_NODE_ID, b"big_and_frag.bin")
        .expect("create target");
    let mut reference = pattern(20 * BLOCK_SIZE, 0x10);
    fs.write_at(target, 0, &reference).expect("write 20-block extent 0");

    // Append 7 non-contiguous 1-block extents by interleaving 1-block blockers.
    for i in 0..7u8 {
        let bname = [b'b', b'0' + i];
        let blk = fs.create_file(ROOT_NODE_ID, &bname).expect("create blocker");
        fs.write_at(blk, 0, &[0xF0 + i; BLOCK_SIZE]).expect("write blocker");

        let chunk = pattern(BLOCK_SIZE, 0x60 + i);
        let off = reference.len() as u32;
        fs.write_at(target, off, &chunk).expect("append 1-block extent");
        reference.extend_from_slice(&chunk);
    }

    let node_before = fs.read_node(target).expect("read target");
    assert_eq!(node_before.extent_count, MAX_INLINE_EXTENTS as u32);
    assert_eq!(node_before.extents[0].blocks, 20);

    // Consume remaining free space until only 8 free blocks remain (< 20!).
    let pad = fs.create_file(ROOT_NODE_ID, b"pad.bin").expect("create pad");
    let free_now = fs.free_blocks();
    assert!(free_now > 8);
    let pad_blocks = (free_now - 8) + 1; // pad already holds 1 headroom block
    fs.write_at(pad, 0, &vec![0xABu8; (pad_blocks as usize) * BLOCK_SIZE])
        .expect("write pad");
    assert_eq!(fs.free_blocks(), 8);

    // Overwrite logical block 10 right in the middle of the 20-block extent 0!
    let patch = pattern(BLOCK_SIZE, 0xEE);
    fs.write_at(target, (10 * BLOCK_SIZE) as u32, &patch)
        .expect("mid-extent CoW must succeed via tight-space side compaction");
    reference[10 * BLOCK_SIZE..11 * BLOCK_SIZE].copy_from_slice(&patch);

    let node_after = fs.read_node(target).expect("read target after");
    assert!((node_after.extent_count as usize) <= MAX_INLINE_EXTENTS);
    let mut got = vec![0u8; reference.len()];
    assert_eq!(
        fs.read_at(target, 0, &mut got).expect("read back") as usize,
        reference.len()
    );
    assert_eq!(got, reference);
    assert_clean(&fs.fsck(false).expect("fsck after side compaction"));
}

#[test]
fn multi_crc_block_cow_and_snapshot_restore() {
    // 1200 blocks -> 2 CRC-table blocks (block 0: LBAs 0..1023, block 1: 1024..1199).
    let mut dev = VecBlockDev::new(1200);
    crate::mkfs::format(&mut dev).expect("mkfs 1200");

    let initial = pattern(32 * BLOCK_SIZE, 0x31);
    let span_id = {
        let mut fs = Fs::open(&mut dev).expect("open");
        assert_eq!(fs.layout().crc_table_blocks, 2);

        // Place filler so `span.bin` straddles LBA 1024 (CRC blocks 0 and 1).
        let filler = fs.create_file(ROOT_NODE_ID, b"fill.bin").expect("create fill");
        fs.write_at(filler, 0, &vec![0x12u8; 984 * BLOCK_SIZE])
            .expect("write fill");

        let span = fs.create_file(ROOT_NODE_ID, b"span.bin").expect("create span");
        fs.write_at(span, 0, &initial).expect("write span");
        let lbas = collect_node_lbas(&fs.read_node(span).expect("span node"));
        assert!(lbas.iter().any(|&b| b < CRC_ENTRIES_PER_BLOCK));
        assert!(lbas.iter().any(|&b| b >= CRC_ENTRIES_PER_BLOCK));
        assert_clean(&fs.fsck(false).expect("fsck pre-snap"));
        span
    };

    crate::snapshot::create(&mut dev, 4242).expect("snapshot create");

    let mut expected = initial.clone();
    {
        let mut fs = Fs::open(&mut dev).expect("open post-snap");
        // Overwrite across the LBA 1024 boundary so both CRC blocks update in one CoW txn.
        let patch = pattern(12 * BLOCK_SIZE, 0xC4);
        let off = 10 * BLOCK_SIZE + 777;
        fs.write_at(span_id, off as u32, &patch)
            .expect("cow across crc boundary");
        expected[off..off + patch.len()].copy_from_slice(&patch);
    }

    // Verify persistence across remount + fsck.
    {
        let mut fs = Fs::open(&mut dev).expect("remount");
        let mut got = vec![0u8; expected.len()];
        assert_eq!(
            fs.read_at(span_id, 0, &mut got).expect("read span") as usize,
            expected.len()
        );
        assert_eq!(got, expected);
        assert_clean(&fs.fsck(false).expect("fsck post-cow multi-crc"));
    }

    // Restore snapshot and verify pre-overwrite bytes across both CRC blocks.
    crate::snapshot::restore(&mut dev).expect("restore multi-crc");
    let mut fs = Fs::open(&mut dev).expect("open restored multi-crc");
    let mut restored = vec![0u8; initial.len()];
    assert_eq!(
        fs.read_at(span_id, 0, &mut restored).expect("read restored span") as usize,
        initial.len()
    );
    assert_eq!(restored, initial);
    assert_clean(&fs.fsck(false).expect("fsck post-restore multi-crc"));
}

#[test]
fn six_crc_blocks_cow_splits_high_crc_journal_batches_cleanly() {
    // 6200 blocks -> 7 CRC-table blocks (block 0 + high blocks 1..=6).
    // Carve 5 free holes — one inside each of CRC blocks 1, 2, 3, 4, and 5 —
    // then CoW-write a single 50-block file that lands across all 5 high CRC
    // blocks simultaneously (dirtying CRC blocks 0..=5 = 6 CRC blocks, which
    // alongside node_block + bitmap_block = 8 > MAX_JOURNAL_OPS = 7).
    let mut dev = VecBlockDev::new(6200);
    crate::mkfs::format(&mut dev).expect("mkfs 6200");

    let mut fs = Fs::open(&mut dev).expect("open 6200");
    assert_eq!(fs.layout().crc_table_blocks, 7);

    // Fill blocks up past LBA 5200 with 5 large files, then shrink each by 10
    // blocks to leave a 10-block hole in each of CRC blocks 1, 2, 3, 4, and 5.
    let mut fillers = [0u32; 5];
    for (i, slot) in fillers.iter_mut().enumerate() {
        let name = [b'f', b'0' + i as u8];
        let id = fs.create_file(ROOT_NODE_ID, &name).expect("create filler");
        let blocks = if i == 0 { 1030 } else { 1024 };
        fs.truncate(id, (blocks * BLOCK_SIZE) as u32).expect("grow filler");
        *slot = id;
    }
    // Plug the tail beyond the last filler so all free runs of size 10 come
    // from our 5 holes across CRC blocks 1..=5. Because `tail` starts with 1
    // headroom block and CoW allocates the new run before freeing block 0,
    // `tail` can grow to `tail_free` blocks (leaving 1 free block at tail's
    // freed headroom LBA).
    let tail = fs.create_file(ROOT_NODE_ID, b"tail").expect("create tail");
    let tail_free = fs.free_blocks();
    fs.truncate(tail, (tail_free as usize * BLOCK_SIZE) as u32)
        .expect("fill tail");
    assert_eq!(fs.free_blocks(), 1);

    // Carve a 10-block hole at the end of each filler (one per CRC block 1..=5).
    for (i, &id) in fillers.iter().enumerate() {
        let blocks = if i == 0 { 1030 } else { 1024 };
        fs.truncate(id, ((blocks - 10) * BLOCK_SIZE) as u32)
            .expect("carve hole");
    }
    assert_eq!(fs.free_blocks(), 51);

    // `create_file` claims the 1 leftover headroom block; the 50-block write
    // must then span all 5 ten-block holes across high CRC blocks 1..=5!
    let multi = fs.create_file(ROOT_NODE_ID, b"multi.bin").expect("create multi");
    // Overwrite + grow multi.bin to 50 blocks: must claim chunks in ALL 5 high
    // CRC blocks (indices 1, 2, 3, 4, 5) + CRC block 0 = 6 dirty CRC blocks!
    let payload = pattern(50 * BLOCK_SIZE, 0x6D);
    fs.write_at(multi, 0, &payload)
        .expect("write spanning 5 high CRC blocks must split journal cleanly");

    // Verify the file's extents indeed span >= 5 distinct high CRC blocks.
    let node = fs.read_node(multi).expect("read multi node");
    let mut high_crc_mask = 0u32;
    for lba in collect_node_lbas(&node) {
        let idx = lba / CRC_ENTRIES_PER_BLOCK;
        if idx >= 1 {
            high_crc_mask |= 1u32 << idx;
        }
    }
    assert!(
        high_crc_mask.count_ones() >= 5,
        "expected >= 5 high CRC blocks touched, got mask {high_crc_mask:#x}"
    );

    drop(fs);
    // Remount and verify readback + clean fsck.
    let mut fs = Fs::open(&mut dev).expect("remount 6200");
    let mut got = vec![0u8; payload.len()];
    assert_eq!(
        fs.read_at(multi, 0, &mut got).expect("read multi") as usize,
        payload.len()
    );
    assert_eq!(got, payload);
    assert_clean(&fs.fsck(false).expect("fsck 6200"));
}

#[test]
fn sparse_gap_zeroing_and_truncate_cow_preserve_snapshot() {
    let mut dev = VecBlockDev::new(128);
    crate::mkfs::format(&mut dev).expect("mkfs");

    let mut initial = vec![0u8; 3 * BLOCK_SIZE];
    initial[0..BLOCK_SIZE].fill(0xAA);
    initial[BLOCK_SIZE..2 * BLOCK_SIZE].fill(0xBB);
    initial[2 * BLOCK_SIZE..3 * BLOCK_SIZE].fill(0xCC);

    let file_id = {
        let mut fs = Fs::open(&mut dev).expect("open");
        let id = fs.create_file(ROOT_NODE_ID, b"trunc.bin").expect("create");
        fs.write_at(id, 0, &initial).expect("write initial");
        id
    };

    crate::snapshot::create(&mut dev, 9001).expect("snapshot create");

    // (a) Truncate shrink to partial tail (BLOCK_SIZE + 17), then grow back to 3 blocks.
    {
        let mut fs = Fs::open(&mut dev).expect("open a");
        fs.truncate(file_id, (BLOCK_SIZE + 17) as u32)
            .expect("shrink partial tail");
        assert_clean(&fs.fsck(false).expect("fsck after shrink"));

        fs.truncate(file_id, (3 * BLOCK_SIZE) as u32).expect("regrow");
        let mut buf = vec![0xFFu8; 3 * BLOCK_SIZE];
        assert_eq!(
            fs.read_at(file_id, 0, &mut buf).expect("read regrown") as usize,
            3 * BLOCK_SIZE
        );
        assert!(buf[0..BLOCK_SIZE].iter().all(|&b| b == 0xAA));
        assert!(buf[BLOCK_SIZE..BLOCK_SIZE + 17].iter().all(|&b| b == 0xBB));
        assert!(buf[BLOCK_SIZE + 17..3 * BLOCK_SIZE].iter().all(|&b| b == 0));
        assert_clean(&fs.fsck(false).expect("fsck after regrow"));
    }

    // Restore snapshot -> exact 0xAA / 0xBB / 0xCC bytes intact.
    crate::snapshot::restore(&mut dev).expect("restore a");
    {
        let mut fs = Fs::open(&mut dev).expect("open restored a");
        let mut buf = vec![0u8; 3 * BLOCK_SIZE];
        fs.read_at(file_id, 0, &mut buf).expect("read restored a");
        assert_eq!(buf, initial);
        assert_clean(&fs.fsck(false).expect("fsck restored a"));
    }

    // (b) Truncate down to 10 bytes, then sparse write at offset 9000.
    // Note: snapshot remains present after restore.
    {
        let mut fs = Fs::open(&mut dev).expect("open b");
        fs.truncate(file_id, 10).expect("shrink to 10");
        fs.write_at(file_id, 9000, b"SPARSE").expect("sparse write");
        let mut buf = vec![0xFFu8; 9006];
        assert_eq!(fs.read_at(file_id, 0, &mut buf).expect("read sparse") as usize, 9006);
        assert!(buf[0..10].iter().all(|&b| b == 0xAA));
        assert!(buf[10..9000].iter().all(|&b| b == 0));
        assert_eq!(&buf[9000..9006], b"SPARSE");
        assert_clean(&fs.fsck(false).expect("fsck sparse"));
    }

    crate::snapshot::restore(&mut dev).expect("restore b");
    {
        let mut fs = Fs::open(&mut dev).expect("open restored b");
        let mut buf = vec![0u8; 3 * BLOCK_SIZE];
        fs.read_at(file_id, 0, &mut buf).expect("read restored b");
        assert_eq!(buf, initial);
        assert_clean(&fs.fsck(false).expect("fsck restored b"));
    }

    // (c) Truncate to 0 bytes -> extent_count == 0 -> restore recovers full 3 blocks.
    {
        let mut fs = Fs::open(&mut dev).expect("open c");
        fs.truncate(file_id, 0).expect("truncate to 0");
        let node = fs.read_node(file_id).expect("node at 0");
        assert_eq!(node.size_bytes, 0);
        assert_eq!(node.extent_count, 0);
        assert_clean(&fs.fsck(false).expect("fsck at 0"));
    }

    crate::snapshot::restore(&mut dev).expect("restore c");
    let mut fs = Fs::open(&mut dev).expect("open restored c");
    let mut buf = vec![0u8; 3 * BLOCK_SIZE];
    fs.read_at(file_id, 0, &mut buf).expect("read restored c");
    assert_eq!(buf, initial);
    assert_clean(&fs.fsck(false).expect("fsck restored c"));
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
fn ffi_snapshot_cow_roundtrip_matches_boot_selftest() {
    let mut backing = VecBlockDev::new(64);
    let desc = crate::ffi::DuetFsDevice {
        cookie: (&mut backing as *mut VecBlockDev).cast(),
        block_count: 64,
        read_only: 0,
        read: Some(vec_read),
        write: Some(vec_write),
        flush: Some(crate::test_support::noop_flush),
        ..crate::ffi::DuetFsDevice::NONE
    };
    let pre_path = b"/snap_pre.bin\0";
    let post_path = b"/snap_post.bin\0";
    let pre_payload = b"pre-snapshot";
    let post_payload = b"post-overwrite";

    unsafe {
        assert_eq!(crate::ffi::duetfs_mkfs(&desc), 0);

        let mut pre_id = 0u32;
        assert_eq!(
            crate::ffi::duetfs_create_path(&desc, pre_path.as_ptr(), pre_path.len(), NODE_KIND_FILE, &mut pre_id),
            0
        );
        let mut wrote = 0usize;
        assert_eq!(
            crate::ffi::duetfs_write_at(
                &desc,
                pre_id,
                0,
                pre_payload.as_ptr().cast(),
                pre_payload.len(),
                &mut wrote
            ),
            0
        );
        assert_eq!(wrote, pre_payload.len());

        assert_eq!(crate::ffi::duetfs_snapshot_create(&desc, 123_456_789), 0);
        assert_eq!(crate::ffi::duetfs_snapshot_present(&desc), 1);

        let mut post_id = 0u32;
        assert_eq!(
            crate::ffi::duetfs_create_path(&desc, post_path.as_ptr(), post_path.len(), NODE_KIND_FILE, &mut post_id),
            0
        );
        assert_eq!(
            crate::ffi::duetfs_write_at(
                &desc,
                pre_id,
                0,
                post_payload.as_ptr().cast(),
                post_payload.len(),
                &mut wrote
            ),
            0
        );
        assert_eq!(wrote, post_payload.len());

        let mut rep = crate::ffi::DuetFsFsckReport::default();
        assert_eq!(crate::ffi::duetfs_fsck(&desc, 0, &mut rep), 0);
        assert_eq!(rep.leaked_blocks, 0);
        assert_eq!(rep.missing_blocks, 0);
        assert_eq!(rep.block_crc_mismatch, 0);

        let mut buf = [0u8; 32];
        let mut got = 0usize;
        assert_eq!(
            crate::ffi::duetfs_read_file(&desc, pre_id, 0, buf.as_mut_ptr().cast(), buf.len(), &mut got),
            0
        );
        assert_eq!(&buf[..got], post_payload);

        assert_eq!(crate::ffi::duetfs_snapshot_restore(&desc), 0);

        let mut res = crate::ffi::DuetFsLookupResult {
            kind: 0,
            node_id: 0,
            size_bytes: 0,
            child_count: 0,
            mode: 0,
        };
        assert_eq!(
            crate::ffi::duetfs_lookup(&desc, post_path.as_ptr(), post_path.len(), &mut res),
            2 // STATUS_NOT_FOUND
        );

        buf.fill(0);
        got = 0;
        assert_eq!(
            crate::ffi::duetfs_read_file(&desc, pre_id, 0, buf.as_mut_ptr().cast(), buf.len(), &mut got),
            0
        );
        assert_eq!(&buf[..got], pre_payload);

        rep = crate::ffi::DuetFsFsckReport::default();
        assert_eq!(crate::ffi::duetfs_fsck(&desc, 0, &mut rep), 0);
        assert_eq!(rep.leaked_blocks, 0);
        assert_eq!(rep.missing_blocks, 0);
        assert_eq!(rep.block_crc_mismatch, 0);
    }
}

#[test]
fn same_fs_handle_stays_clean_after_transient_commit_io_error() {
    let mut inner = VecBlockDev::new(64);
    crate::mkfs::format(&mut inner).expect("mkfs");
    let journal_lba = crate::format::DiskLayout::for_total_blocks(64)
        .expect("layout")
        .journal_lba;
    let mut dev = CrashBlockDev::new(inner, journal_lba);

    let initial_a = pattern(2 * BLOCK_SIZE, 0x41);
    let mut fs = Fs::open(&mut dev).expect("open");
    let a = fs.create_file(ROOT_NODE_ID, b"a.bin").expect("create a");
    fs.write_at(a, 0, &initial_a).expect("write a");
    let a_lbas_before = collect_node_lbas(&fs.read_node(a).expect("node a before"));
    let free_before = fs.free_blocks();

    // Inject a transient I/O failure right at journal COMMITTED descriptor write.
    fs.dev.arm(CrashMode::BeforeCommit);
    let failed_patch = pattern(2 * BLOCK_SIZE, 0xEE);
    assert!(matches!(fs.write_at(a, 0, &failed_patch), Err(FsError::Io)));
    assert!(fs.dev.saw_commit_write);
    fs.dev.disarm();

    // Reuse the SAME mounted `Fs` handle without reopening:
    // 1. Live bitmap free count must match pre-failure state (old live LBAs of
    //    a.bin were NOT left marked free in memory!).
    assert_eq!(fs.free_blocks(), free_before);
    // 2. Creating and writing a second file must NOT allocate any of a.bin's
    //    live LBAs or flush uncommitted CRCs.
    let b = fs.create_file(ROOT_NODE_ID, b"b.bin").expect("create b");
    let b_payload = pattern(3 * BLOCK_SIZE, 0x77);
    fs.write_at(b, 0, &b_payload).expect("write b on same Fs");
    let b_lbas = collect_node_lbas(&fs.read_node(b).expect("node b"));
    for lba in &a_lbas_before {
        assert!(
            !b_lbas.contains(lba),
            "b.bin allocated a.bin's live LBA {lba} after failed commit!"
        );
    }

    // 3. a.bin still has exact original bytes and fsck is 100% clean.
    let mut got_a = vec![0u8; initial_a.len()];
    assert_eq!(fs.read_at(a, 0, &mut got_a).expect("read a") as usize, initial_a.len());
    assert_eq!(got_a, initial_a);
    let mut got_b = vec![0u8; b_payload.len()];
    assert_eq!(fs.read_at(b, 0, &mut got_b).expect("read b") as usize, b_payload.len());
    assert_eq!(got_b, b_payload);
    assert_clean(&fs.fsck(false).expect("fsck after reusing same Fs handle"));
}

// Deep-pass A-B8: page-cache writeback of a DuetFS mapping goes through
// write_in_place with the size it snapshotted; a truncate since then must
// not be undone by re-extending the file.
#[test]
fn write_in_place_never_extends_past_live_size() {
    let mut dev = VecBlockDev::new(128);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let mut fs = Fs::open(&mut dev).expect("open");
    let id = fs.create_file(ROOT_NODE_ID, b"mapped.bin").expect("create");
    fs.write_at(id, 0, &pattern(2 * BLOCK_SIZE, 0x21))
        .expect("initial write");
    fs.truncate(id, 10).expect("truncate");
    let page = [0x5Au8; BLOCK_SIZE];
    // Directory node is rejected with NotAFile.
    assert!(matches!(
        fs.write_in_place(ROOT_NODE_ID, 0, &page),
        Err(FsError::NotAFile)
    ));
    // Page 1 lies wholly past the live size: nothing is written.
    assert_eq!(fs.write_in_place(id, BLOCK_SIZE as u32, &page).expect("past eof"), 0);
    // Exact EOF: nothing is written.
    assert_eq!(fs.write_in_place(id, 10, &page).expect("at eof"), 0);
    // Page 0: only the 10 live bytes.
    assert_eq!(fs.write_in_place(id, 0, &page).expect("in place"), 10);
    assert_eq!(fs.read_node(id).expect("node").size_bytes, 10);
    let mut got = [0u8; 10];
    assert_eq!(fs.read_at(id, 0, &mut got).expect("read back") as usize, 10);
    assert_eq!(got, [0x5Au8; 10]);
    // Partial write starting mid-file clamps to the remaining live tail.
    assert_eq!(fs.write_in_place(id, 6, &[0xA5u8; 16]).expect("mid clamp"), 4);
    assert_eq!(fs.read_node(id).expect("node after mid").size_bytes, 10);
    assert_eq!(fs.read_at(id, 0, &mut got).expect("read after mid") as usize, 10);
    assert_eq!(&got[..6], &[0x5Au8; 6]);
    assert_eq!(&got[6..10], &[0xA5u8; 4]);
    assert_clean(&fs.fsck(false).expect("fsck"));

    // Read-only volume rejects write_in_place with ReadOnly.
    drop(fs);
    dev.read_only = true;
    let mut ro_fs = Fs::open(&mut dev).expect("open ro");
    assert!(matches!(
        ro_fs.write_in_place(id, 0, &[0x11u8; 4]),
        Err(FsError::ReadOnly)
    ));
}

#[test]
fn ffi_write_in_place_clamps_and_enforces_ingress_bounds() {
    let mut backing = VecBlockDev::new(128);
    let desc = crate::ffi::DuetFsDevice {
        cookie: (&mut backing as *mut VecBlockDev).cast(),
        block_count: 128,
        read_only: 0,
        read: Some(vec_read),
        write: Some(vec_write),
        flush: Some(crate::test_support::noop_flush),
        ..crate::ffi::DuetFsDevice::NONE
    };
    let path = b"/mapped_ffi.bin\0";
    let init = pattern(2 * BLOCK_SIZE, 0x33);
    let page = [0x6Cu8; BLOCK_SIZE];

    unsafe {
        assert_eq!(crate::ffi::duetfs_mkfs(&desc), 0);
        let mut fid = 0u32;
        assert_eq!(
            crate::ffi::duetfs_create_path(&desc, path.as_ptr(), path.len(), NODE_KIND_FILE, &mut fid),
            0
        );
        let mut wrote = 0usize;
        assert_eq!(
            crate::ffi::duetfs_write_at(&desc, fid, 0, init.as_ptr().cast(), init.len(), &mut wrote),
            0
        );
        assert_eq!(wrote, init.len());
        assert_eq!(crate::ffi::duetfs_truncate(&desc, fid, 10), 0);

        // Past-EOF writeback succeeds with 0 written and does not extend.
        wrote = 99;
        assert_eq!(
            crate::ffi::duetfs_write_in_place(
                &desc,
                fid,
                BLOCK_SIZE as u32,
                page.as_ptr().cast(),
                page.len(),
                &mut wrote
            ),
            0
        );
        assert_eq!(wrote, 0);

        // High offset (u32::MAX) also returns STATUS_OK + 0 (no offset+len overflow error).
        wrote = 99;
        assert_eq!(
            crate::ffi::duetfs_write_in_place(&desc, fid, u32::MAX, page.as_ptr().cast(), 16, &mut wrote),
            0
        );
        assert_eq!(wrote, 0);

        // Partial clamp at offset 0: writes exactly 10 bytes, size stays 10.
        assert_eq!(
            crate::ffi::duetfs_write_in_place(&desc, fid, 0, page.as_ptr().cast(), page.len(), &mut wrote),
            0
        );
        assert_eq!(wrote, 10);

        let mut size_bytes = 0u32;
        assert_eq!(crate::ffi::duetfs_node_size(&desc, fid, &mut size_bytes), 0);
        assert_eq!(size_bytes, 10);

        let mut got = [0u8; 32];
        let mut copied = 0usize;
        assert_eq!(
            crate::ffi::duetfs_read_file(&desc, fid, 0, got.as_mut_ptr().cast(), got.len(), &mut copied),
            0
        );
        assert_eq!(copied, 10);
        assert_eq!(&got[..10], &[0x6Cu8; 10]);

        // Ingress bounds: null src with non-zero len, oversized src_max, overlapping out_written.
        assert_eq!(
            crate::ffi::duetfs_write_in_place(&desc, fid, 0, core::ptr::null(), 8, &mut wrote),
            1
        );
        let too_big = (CRC_ENTRIES_PER_BLOCK as usize) * BLOCK_SIZE + 1;
        assert_eq!(
            crate::ffi::duetfs_write_in_place(&desc, fid, 0, page.as_ptr().cast(), too_big, &mut wrote),
            1
        );
        let mut overlap = 0usize;
        assert_eq!(
            crate::ffi::duetfs_write_in_place(
                &desc,
                fid,
                0,
                (&overlap as *const usize).cast(),
                core::mem::size_of::<usize>(),
                &mut overlap
            ),
            1
        );

        // Read-only descriptor fails with kStatusReadOnly (11).
        let ro_desc = crate::ffi::DuetFsDevice { read_only: 1, ..desc };
        assert_eq!(
            crate::ffi::duetfs_write_in_place(&ro_desc, fid, 0, page.as_ptr().cast(), 4, &mut wrote),
            11
        );

        // Clean fsck after all operations.
        let mut rep = crate::ffi::DuetFsFsckReport::default();
        assert_eq!(crate::ffi::duetfs_fsck(&desc, 0, &mut rep), 0);
        assert_eq!(rep.leaked_blocks, 0);
        assert_eq!(rep.missing_blocks, 0);
        assert_eq!(rep.orphan_nodes, 0);
        assert_eq!(rep.bad_extents, 0);
        assert_eq!(rep.block_crc_mismatch, 0);
        assert_eq!(rep.link_count_mismatch, 0);
    }
}
