// Regression tests for Deep Pass slice s22 DuetFS findings:
//   - db:s22:01: corrupted allocation bitmap CRC rejected at open / before alloc
//   - db:s22:02: corrupted node-table block CRC rejected by read_node / unlink
//   - db:s22:06: fsck(repair=true) refuses bitmap replacement when bad_extents > 0
//   - dual:s22:3+4: xattr_set and non-last xattr_remove CoW instead of overwriting pinned LBA
//   - dual:s22:4+5: xattr_remove / xattr_set never leave a live node referencing a free block
//   - dual:s22:5+2: snapshot::restore clears pending journal, verifies slot CRCs,
//                   and records a durable restore-in-progress state across every crash point

use alloc::vec::Vec;
use core::cell::Cell;

use crate::block_dev::{BlockDevice, BlockError, BlockResult};
use crate::crc32::crc32;
use crate::format::{
    BITMAP_LBA, BLOCK_SIZE, COMPAT_JOURNAL_LBA as JOURNAL_LBA, COMPAT_SNAPSHOT_LBA as SNAPSHOT_LBA,
    JOURNAL_STATE_COMMITTED, MAX_INLINE_EXTENTS, NODES_PER_BLOCK, NODE_KIND_UNUSED, NODE_SIZE, ROOT_NODE_ID,
    SNAPSHOT_BITMAP_OFFSET, SNAPSHOT_SB_OFFSET, SUPERBLOCK_LBA,
};
use crate::fs::{compute_sb_crc, Fs, FsError};
use crate::journal;
use crate::snapshot;
use crate::test_support::VecBlockDev;

fn clone_dev(base: &VecBlockDev) -> VecBlockDev {
    VecBlockDev {
        blocks: base.blocks.clone(),
        read_only: base.read_only,
    }
}

fn bitmap_is_set(dev: &VecBlockDev, lba: u32) -> bool {
    let byte = (lba / 8) as usize;
    let mask = 1u8 << (lba % 8);
    (dev.blocks[BITMAP_LBA as usize][byte] & mask) != 0
}

fn bitmap_toggle(dev: &mut VecBlockDev, lba: u32) {
    let byte = (lba / 8) as usize;
    let mask = 1u8 << (lba % 8);
    dev.blocks[BITMAP_LBA as usize][byte] ^= mask;
}

fn assert_fsck_clean<D: BlockDevice + ?Sized>(fs: &mut Fs<'_, D>) {
    let r = fs.fsck(false).expect("fsck(false)");
    assert_eq!(r.leaked_blocks, 0, "leaked_blocks");
    assert_eq!(r.missing_blocks, 0, "missing_blocks");
    assert_eq!(r.orphan_nodes, 0, "orphan_nodes");
    assert_eq!(r.bad_extents, 0, "bad_extents");
    assert_eq!(r.block_crc_mismatch, 0, "block_crc_mismatch");
    assert_eq!(r.link_count_mismatch, 0, "link_count_mismatch");
}

struct RecordingDev {
    inner: VecBlockDev,
    writes: Vec<(u32, [u8; BLOCK_SIZE])>,
}

impl BlockDevice for RecordingDev {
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
        self.inner.write_block(lba, src)?;
        let mut copy = [0u8; BLOCK_SIZE];
        copy.copy_from_slice(src);
        self.writes.push((lba, copy));
        Ok(())
    }
}

/// Fails one write triggered after a watch predicate fires (simulating a
/// transient I/O error mid-sequence, e.g. right after BITMAP_LBA flush or
/// right after journal COMMITTED lands).
struct OneShotFaultDev {
    inner: VecBlockDev,
    arm_after_bitmap: bool,
    arm_after_commit: bool,
    journal_lba: u32,
    armed: Cell<bool>,
    fired: Cell<bool>,
    enabled: bool,
}

impl OneShotFaultDev {
    fn new(inner: VecBlockDev, journal_lba: u32) -> Self {
        Self {
            inner,
            arm_after_bitmap: false,
            arm_after_commit: false,
            journal_lba,
            armed: Cell::new(false),
            fired: Cell::new(false),
            enabled: false,
        }
    }
}

impl BlockDevice for OneShotFaultDev {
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
        if self.enabled && self.armed.get() && !self.fired.get() {
            self.fired.set(true);
            return Err(BlockError::Io);
        }
        self.inner.write_block(lba, src)?;
        if self.enabled && !self.fired.get() {
            if self.arm_after_bitmap && lba == BITMAP_LBA {
                self.armed.set(true);
            }
            if self.arm_after_commit && lba == self.journal_lba && src.len() >= 8 {
                let state = u32::from_le_bytes([src[4], src[5], src[6], src[7]]);
                if state == JOURNAL_STATE_COMMITTED {
                    self.armed.set(true);
                }
            }
        }
        Ok(())
    }
}

// -------- db:s22:01 --------

#[test]
fn db_s22_01_corrupted_bitmap_crc_rejected_before_alloc() {
    let mut dev = VecBlockDev::new(64);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let victim_lba;
    {
        let mut fs = Fs::open(&mut dev).expect("open");
        let id = fs.create_file(ROOT_NODE_ID, b"live.txt").expect("create");
        fs.write_at(id, 0, &[0xABu8; BLOCK_SIZE]).expect("write");
        let node = fs.read_node(id).expect("read node");
        victim_lba = node.extents[0].block;
        assert!(bitmap_is_set(&dev, victim_lba));
    }

    // Flip the live block's bitmap bit to "free" without updating the CRC table.
    bitmap_toggle(&mut dev, victim_lba);
    assert!(!bitmap_is_set(&dev, victim_lba));

    // Normal open MUST refuse to mount a volume whose bitmap fails its stored CRC.
    assert!(
        matches!(Fs::open(&mut dev), Err(FsError::Corrupt)),
        "Fs::open must reject corrupted BITMAP_LBA CRC"
    );
}

// -------- db:s22:02 --------

#[test]
fn db_s22_02_corrupted_node_block_crc_rejected_on_read_and_unlink() {
    let mut dev = VecBlockDev::new(64);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let (a_lba, b_id, node_table_lba);
    {
        let mut fs = Fs::open(&mut dev).expect("open");
        let a_id = fs.create_file(ROOT_NODE_ID, b"a.bin").expect("create a");
        fs.write_at(a_id, 0, &[0x11u8; BLOCK_SIZE]).expect("write a");
        let a_node = fs.read_node(a_id).expect("read a");
        a_lba = a_node.extents[0].block;

        b_id = fs.create_file(ROOT_NODE_ID, b"b.bin").expect("create b");
        fs.write_at(b_id, 0, &[0x22u8; BLOCK_SIZE]).expect("write b");
        node_table_lba = fs.layout.node_table_lba;
    }

    // Rewrite b.bin's inline extent LBA directly inside the node table to point
    // at a.bin's valid allocated data block without updating the node-block CRC.
    let blk_lba = node_table_lba + b_id / (NODES_PER_BLOCK as u32);
    let node_off = (b_id as usize % NODES_PER_BLOCK) * NODE_SIZE;
    let extent_block_off = node_off + core::mem::offset_of!(crate::format::Node, extents);
    dev.blocks[blk_lba as usize][extent_block_off..extent_block_off + 4].copy_from_slice(&a_lba.to_le_bytes());

    let mut fs = Fs::open(&mut dev).expect("open");
    assert!(
        matches!(fs.read_node(b_id), Err(FsError::Corrupt)),
        "read_node must verify node-table block CRC"
    );
    assert!(
        matches!(fs.unlink(ROOT_NODE_ID, b"b.bin"), Err(FsError::Corrupt)),
        "unlink must refuse to act on corrupted node-table block"
    );
    assert!(
        bitmap_is_set(&dev, a_lba),
        "a.bin's live block must remain allocated after refused unlink"
    );
}

// -------- db:s22:06 --------

#[test]
fn db_s22_06_fsck_repair_refuses_bitmap_overwrite_with_bad_extents() {
    let mut dev = VecBlockDev::new(128);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let (ind_blk, ind_data_lba);
    {
        let mut fs = Fs::open(&mut dev).expect("open");
        let id = fs.create_file(ROOT_NODE_ID, b"frag.bin").expect("create frag");
        // Allocate 9 non-contiguous extents (alternating with spacer files) so
        // frag.bin spills into a single-level indirect extent block.
        let mut spacers = Vec::new();
        for i in 0..=MAX_INLINE_EXTENTS {
            fs.write_at(id, (i * BLOCK_SIZE) as u32, &[i as u8; BLOCK_SIZE])
                .expect("write frag block");
            if i < MAX_INLINE_EXTENTS {
                let sname = alloc::format!("s{i}");
                let sid = fs.create_file(ROOT_NODE_ID, sname.as_bytes()).expect("create spacer");
                fs.write_at(sid, 0, &[0xCCu8; BLOCK_SIZE]).expect("write spacer");
                spacers.push(sid);
            }
        }
        let node = fs.read_node(id).expect("read frag node");
        assert_ne!(node.indirect_extent_block, 0, "frag.bin must have indirect block");
        ind_blk = node.indirect_extent_block;
        let exts = fs.load_node_extents(&node).expect("load extents");
        assert!(exts.len() > MAX_INLINE_EXTENTS);
        ind_data_lba = exts[MAX_INLINE_EXTENTS].block;
    }

    assert!(bitmap_is_set(&dev, ind_data_lba));
    // Corrupt the indirect-extent block header magic so fsck cannot resolve it.
    dev.blocks[ind_blk as usize][0..4].copy_from_slice(b"XXXX");

    let mut fs = Fs::open(&mut dev).expect("open");
    let rep = fs.fsck(true).expect("fsck(repair=true)");
    assert!(
        rep.bad_extents > 0,
        "corrupt indirect header must increment bad_extents"
    );
    assert_eq!(rep.repaired, 0, "fsck must refuse bitmap repair while bad_extents > 0");
    drop(fs);
    assert!(
        bitmap_is_set(&dev, ind_data_lba),
        "indirect extent's data block must NOT be freed by partial fsck repair"
    );
}

// -------- dual:s22:3+4 --------

#[test]
fn dual_s22_3_4_xattr_updates_and_non_last_remove_are_cow_under_snapshot() {
    let mut dev = VecBlockDev::new(64);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let (file_id, orig_xattr_lba, orig_xattr_block);
    {
        let mut fs = Fs::open(&mut dev).expect("open");
        file_id = fs.create_file(ROOT_NODE_ID, b"doc.txt").expect("create");
        fs.xattr_set(file_id, b"user.a", b"original-a").expect("set a");
        fs.xattr_set(file_id, b"user.b", b"original-b").expect("set b");
        let node = fs.read_node(file_id).expect("read node");
        assert_eq!(node.xattr_extent.blocks, 1);
        orig_xattr_lba = node.xattr_extent.block;
        orig_xattr_block = dev.blocks[orig_xattr_lba as usize];
    }

    snapshot::create(&mut dev, 100).expect("snapshot create");

    {
        let mut fs = Fs::open(&mut dev).expect("open after snap");
        // Update existing xattr (must CoW to a new unpinned LBA).
        fs.xattr_set(file_id, b"user.a", b"updated-a-after-snap")
            .expect("xattr update");
        let node_after_set = fs.read_node(file_id).expect("read node");
        assert_ne!(
            node_after_set.xattr_extent.block, orig_xattr_lba,
            "xattr_set must CoW instead of overwriting snapshot-pinned LBA"
        );
        assert_eq!(
            fs.dev.blocks[orig_xattr_lba as usize], orig_xattr_block,
            "pinned xattr block must remain byte-identical after xattr_set"
        );

        // Non-last xattr_remove (must also CoW instead of overwriting pinned LBA).
        fs.xattr_remove(file_id, b"user.b").expect("xattr remove user.b");
        let node_after_rm = fs.read_node(file_id).expect("read node");
        assert_ne!(
            node_after_rm.xattr_extent.block, orig_xattr_lba,
            "non-last xattr_remove must not overwrite snapshot-pinned LBA"
        );
        assert_eq!(
            fs.dev.blocks[orig_xattr_lba as usize], orig_xattr_block,
            "pinned xattr block must remain byte-identical after xattr_remove"
        );
    }

    snapshot::restore(&mut dev).expect("snapshot restore");
    let mut fs = Fs::open(&mut dev).expect("open after restore");
    let mut out = [0u8; 64];
    let n_a = fs.xattr_get(file_id, b"user.a", &mut out).expect("get restored user.a");
    assert_eq!(&out[..n_a], b"original-a");
    let n_b = fs.xattr_get(file_id, b"user.b", &mut out).expect("get restored user.b");
    assert_eq!(&out[..n_b], b"original-b");
    assert_fsck_clean(&mut fs);
}

// -------- dual:s22:4+5 --------

#[test]
fn dual_s22_4_5_xattr_remove_last_does_not_free_before_node_commit() {
    let mut base = VecBlockDev::new(64);
    crate::mkfs::format(&mut base).expect("mkfs");
    let (file_id, xattr_lba);
    {
        let mut fs = Fs::open(&mut base).expect("open");
        file_id = fs.create_file(ROOT_NODE_ID, b"f.txt").expect("create");
        fs.xattr_set(file_id, b"user.only", b"val").expect("set only");
        xattr_lba = fs.read_node(file_id).expect("read").xattr_extent.block;
    }

    let mut fault = OneShotFaultDev::new(base, JOURNAL_LBA);
    fault.arm_after_bitmap = true;
    {
        let mut fs = Fs::open(&mut fault).expect("open fault dev");
        fs.dev.enabled = true;
        let _ = fs.xattr_remove(file_id, b"user.only");
        fs.dev.enabled = false;
    }

    // Reopen cleanly (replays any committed journal txn) and assert invariant:
    // if the node still references xattr_lba, xattr_lba MUST remain marked used.
    let fs = Fs::open(&mut fault.inner).expect("reopen");
    let node = fs.read_node(file_id).expect("read node");
    if node.xattr_extent.blocks != 0 {
        assert!(
            bitmap_is_set(&fault.inner, node.xattr_extent.block),
            "live node still references freed xattr block {}",
            xattr_lba
        );
    }
}

#[test]
fn dual_s22_4_5_xattr_set_post_commit_error_never_frees_committed_block() {
    let mut base = VecBlockDev::new(64);
    crate::mkfs::format(&mut base).expect("mkfs");
    let file_id;
    {
        let mut fs = Fs::open(&mut base).expect("open");
        file_id = fs.create_file(ROOT_NODE_ID, b"g.txt").expect("create");
    }

    let mut fault = OneShotFaultDev::new(base, JOURNAL_LBA);
    fault.arm_after_commit = true;
    {
        let mut fs = Fs::open(&mut fault).expect("open fault dev");
        fs.dev.enabled = true;
        let _ = fs.xattr_set(file_id, b"user.first", b"committed-payload");
        fs.dev.enabled = false;
    }

    let fs = Fs::open(&mut fault.inner).expect("reopen");
    let node = fs.read_node(file_id).expect("read node");
    if node.xattr_extent.blocks != 0 {
        assert!(
            bitmap_is_set(&fault.inner, node.xattr_extent.block),
            "xattr_set freed block {} that committed node still points at",
            node.xattr_extent.block
        );
    }
}

// -------- dual:s22:5+2 --------

#[test]
fn dual_s22_5_2_snapshot_restore_verifies_slot_crcs_and_clears_pending_journal() {
    let mut dev = VecBlockDev::new(64);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let (a_id, a_lba, layout);
    {
        let mut fs = Fs::open(&mut dev).expect("open");
        a_id = fs.create_file(ROOT_NODE_ID, b"a.bin").expect("create a");
        fs.write_at(a_id, 0, &[0x11u8; BLOCK_SIZE]).expect("write a");
        a_lba = fs.read_node(a_id).expect("read a").extents[0].block;
        layout = fs.layout;
    }

    snapshot::create(&mut dev, 500).expect("snapshot create");

    // 1. Corrupt snapshot bitmap copy (SB CRC remains valid): restore must reject.
    let snap_bm_lba = (SNAPSHOT_LBA + SNAPSHOT_BITMAP_OFFSET) as usize;
    dev.blocks[snap_bm_lba][0] ^= 0x80;
    assert!(
        matches!(snapshot::restore(&mut dev), Err(FsError::Corrupt)),
        "snapshot::restore must verify snapshot bitmap CRC"
    );
    dev.blocks[snap_bm_lba][0] ^= 0x80;

    // 2. Corrupt snapshot node-table block copy (SB CRC remains valid): restore must reject.
    let snap_nt_lba = (layout.snapshot_lba + layout.snapshot_node_table_offset()) as usize;
    dev.blocks[snap_nt_lba][0] ^= 0x01;
    assert!(
        matches!(snapshot::restore(&mut dev), Err(FsError::Corrupt)),
        "snapshot::restore must verify snapshot node-table block CRCs"
    );
    dev.blocks[snap_nt_lba][0] ^= 0x01;

    // 3. Inject a pending COMMITTED journal txn targeting a_lba with stale 0xEE bytes.
    let stale_payload = [0xEEu8; BLOCK_SIZE];
    journal::inject_committed_for_test(&mut dev, &layout, 99, &[(a_lba, &stale_payload)])
        .expect("inject committed txn");

    snapshot::restore(&mut dev).expect("snapshot restore");
    let mut fs = Fs::open(&mut dev).expect("open after restore");
    let mut buf = [0u8; BLOCK_SIZE];
    let got = fs.read_at(a_id, 0, &mut buf).expect("read a after restore");
    assert_eq!(got as usize, BLOCK_SIZE);
    assert_eq!(
        buf, [0x11u8; BLOCK_SIZE],
        "stale committed journal txn must not replay over restored snapshot"
    );
    assert_fsck_clean(&mut fs);
}

#[test]
fn dual_s22_5_2_snapshot_restore_crash_points_never_mount_mixed_epoch() {
    let mut base = VecBlockDev::new(64);
    crate::mkfs::format(&mut base).expect("mkfs");
    let a_id;
    {
        let mut fs = Fs::open(&mut base).expect("open");
        a_id = fs.create_file(ROOT_NODE_ID, b"a.bin").expect("create a");
        fs.write_at(a_id, 0, &[0x11u8; BLOCK_SIZE]).expect("write a");
    }

    snapshot::create(&mut base, 700).expect("snapshot create");

    // Mutate live state after snapshot.
    {
        let mut fs = Fs::open(&mut base).expect("open after snap");
        let b_id = fs.create_file(ROOT_NODE_ID, b"after.bin").expect("create after");
        fs.write_at(b_id, 0, &[0x22u8; BLOCK_SIZE]).expect("write after");
    }

    // Record every write issued by snapshot::restore.
    let mut rec = RecordingDev {
        inner: clone_dev(&base),
        writes: Vec::new(),
    };
    snapshot::restore(&mut rec).expect("record restore");
    assert!(rec.writes.len() >= 2);

    // Every intermediate crash point 1..writes.len() must either stay cleanly
    // at pre-restore state OR refuse read-only mount and complete cleanly on RW open.
    for cut in 1..rec.writes.len() {
        let mut img = clone_dev(&base);
        for (lba, bytes) in &rec.writes[..cut] {
            img.blocks[*lba as usize] = *bytes;
        }
        // Check what state img is in via read-only mount.
        let mut ro_img = clone_dev(&img);
        ro_img.read_only = true;
        match Fs::open(&mut ro_img) {
            Err(FsError::Corrupt) => {
                // Mid-restore detected: RW open must complete recovery cleanly.
                let mut rw_fs = Fs::open(&mut img).expect("RW open must finish interrupted restore");
                assert!(matches!(rw_fs.lookup_path(b"/after.bin"), Err(FsError::NotFound)));
                let mut buf = [0u8; BLOCK_SIZE];
                rw_fs.read_at(a_id, 0, &mut buf).expect("read restored a");
                assert_eq!(buf, [0x11u8; BLOCK_SIZE]);
                assert_fsck_clean(&mut rw_fs);
            }
            Ok(mut ro_fs) => {
                // If mount succeeded, metadata MUST be fully consistent (no mixed epoch!).
                let r = ro_fs.fsck(false).expect("fsck on mounted crash image");
                assert_eq!(r.block_crc_mismatch, 0, "crash cut {cut}: mixed-epoch CRC mismatch");
                assert_eq!(r.leaked_blocks, 0, "crash cut {cut}: mixed-epoch leaked_blocks");
                assert_eq!(r.missing_blocks, 0, "crash cut {cut}: mixed-epoch missing_blocks");
            }
            Err(_) => panic!("crash cut {cut}: unexpected open error"),
        }
    }

    // Sanity check helper import stays live (used in future tests / verify SB layout).
    let mut sb_copy = unsafe {
        core::ptr::read_unaligned(base.blocks[SNAPSHOT_SB_OFFSET as usize].as_ptr() as *const crate::format::Superblock)
    };
    sb_copy.sb_crc32 = 0;
    assert_ne!(compute_sb_crc(&sb_copy), 0);
    let _ = (NODE_KIND_UNUSED, SUPERBLOCK_LBA, crc32(&[0u8; 4]));
}

// -------- db:s22:00 --------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum IoEvent {
    Write(u32, u32), // (lba, descriptor state if journal lba else u32::MAX)
    Flush,
}

struct FlushTraceDev {
    inner: VecBlockDev,
    journal_lba: u32,
    events: Vec<IoEvent>,
}

impl BlockDevice for FlushTraceDev {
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
        self.inner.write_block(lba, src)?;
        let tag = if lba == self.journal_lba && src.len() >= 8 {
            u32::from_le_bytes([src[4], src[5], src[6], src[7]])
        } else {
            u32::MAX
        };
        self.events.push(IoEvent::Write(lba, tag));
        Ok(())
    }

    fn flush(&mut self) -> BlockResult<()> {
        self.events.push(IoEvent::Flush);
        Ok(())
    }
}

#[test]
fn db_s22_00_journal_apply_and_replay_issue_flush_barriers() {
    let mut base = VecBlockDev::new(64);
    crate::mkfs::format(&mut base).expect("mkfs");
    let layout = crate::format::DiskLayout::for_total_blocks(64).expect("layout");
    let target = layout.data_lba + 1;
    let payload = [0x7Au8; BLOCK_SIZE];

    let mut trace = FlushTraceDev {
        inner: clone_dev(&base),
        journal_lba: layout.journal_lba,
        events: Vec::new(),
    };
    journal::apply(&mut trace, &layout, 1, &[(target, &payload)]).expect("journal apply");

    let slot_pos = trace
        .events
        .iter()
        .position(|e| *e == IoEvent::Write(layout.journal_lba + 1, u32::MAX))
        .expect("payload slot write");
    let commit_pos = trace
        .events
        .iter()
        .position(|e| *e == IoEvent::Write(layout.journal_lba, JOURNAL_STATE_COMMITTED))
        .expect("COMMITTED descriptor write");
    let target_pos = trace
        .events
        .iter()
        .position(|e| *e == IoEvent::Write(target, u32::MAX))
        .expect("target write");
    let clear_pos = trace
        .events
        .iter()
        .position(|e| *e == IoEvent::Write(layout.journal_lba, crate::format::JOURNAL_STATE_EMPTY))
        .expect("EMPTY descriptor write");

    assert!(
        trace.events[slot_pos + 1..commit_pos].contains(&IoEvent::Flush),
        "journal::apply must flush payloads before writing COMMITTED descriptor"
    );
    assert!(
        trace.events[commit_pos + 1..target_pos].contains(&IoEvent::Flush),
        "journal::apply must flush COMMITTED descriptor before overwriting targets"
    );
    assert!(
        trace.events[target_pos + 1..clear_pos].contains(&IoEvent::Flush),
        "journal::apply must flush targets before clearing descriptor to EMPTY"
    );

    // Replay must also flush target writes before clearing descriptor to EMPTY.
    let mut replay_base = clone_dev(&base);
    journal::inject_committed_for_test(&mut replay_base, &layout, 2, &[(target, &payload)]).expect("inject committed");
    let mut rtrace = FlushTraceDev {
        inner: replay_base,
        journal_lba: layout.journal_lba,
        events: Vec::new(),
    };
    journal::replay(&mut rtrace, &layout).expect("journal replay");
    let rt = rtrace
        .events
        .iter()
        .position(|e| *e == IoEvent::Write(target, u32::MAX))
        .expect("replay target write");
    let rc = rtrace
        .events
        .iter()
        .position(|e| *e == IoEvent::Write(layout.journal_lba, crate::format::JOURNAL_STATE_EMPTY))
        .expect("replay clear write");
    assert!(
        rtrace.events[rt + 1..rc].contains(&IoEvent::Flush),
        "journal::replay must flush targets before clearing descriptor to EMPTY"
    );

    // Writable ExternBlockDevice without flush callback must fail closed on flush.
    let mut ext = crate::block_dev::ExternBlockDevice {
        cookie: core::ptr::null_mut(),
        block_count: 64,
        ops: crate::block_dev::ExternBlockDeviceOps {
            read: None,
            write: None,
            flush: None,
            read_many: None,
            write_many: None,
        },
        read_only: false,
        single_only: core::cell::Cell::new(false),
    };
    assert!(
        ext.flush().is_err(),
        "writable ExternBlockDevice with flush=None must fail"
    );
}
