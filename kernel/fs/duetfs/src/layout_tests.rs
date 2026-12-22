// Hosted tests for the multi-block CRC table / dynamic DiskLayout
// (images past the historical 4 MiB single-CRC-block cap, up to the
// 128 MiB single-bitmap-block ceiling).
//
// Real-I/O tests use 1200-block (~4.7 MiB) images: big enough that
// data lands past LBA 1024 (the second CRC-table block), small enough
// to stay fast and tiny in RAM. The 128 MiB end of the range is
// covered by pure layout math.

use alloc::vec;
use alloc::vec::Vec;

use crate::block_dev::BlockDevice;
use crate::crc32::crc32;
use crate::crc_table::CrcTable;
use crate::format::{
    DiskLayout, Superblock, BLOCK_SIZE, COMPAT_DATA_LBA, COMPAT_JOURNAL_LBA, COMPAT_NODE_TABLE_LBA,
    COMPAT_SNAPSHOT_BLOCKS, COMPAT_SNAPSHOT_LBA, CRC_ENTRIES_PER_BLOCK, CRC_TABLE_LBA, JOURNAL_BLOCKS,
    JOURNAL_STATE_COMMITTED, MAX_CRC_TABLE_BLOCKS, MAX_JOURNAL_OPS, MAX_TOTAL_BLOCKS, MIN_TOTAL_BLOCKS,
    NODE_TABLE_BLOCKS, ROOT_NODE_ID, SNAPSHOT_SB_OFFSET, SUPERBLOCK_LBA,
};
use crate::fs::{compute_sb_crc, Fs, FsError};
use crate::journal;
use crate::test_support::VecBlockDev;

const BIG: usize = 1200; // > 1024 blocks -> 2 CRC-table blocks

fn sb_of(dev: &VecBlockDev) -> Superblock {
    unsafe { core::ptr::read_unaligned(dev.blocks[SUPERBLOCK_LBA as usize].as_ptr().cast::<Superblock>()) }
}

/// Write `sb` back to LBA 0 with a freshly computed (valid) CRC, so
/// only the layout validation can reject it.
fn put_sb_valid_crc(dev: &mut VecBlockDev, mut sb: Superblock) {
    sb.sb_crc32 = 0;
    sb.sb_crc32 = compute_sb_crc(&sb);
    let raw = unsafe {
        core::slice::from_raw_parts(
            (&sb as *const Superblock).cast::<u8>(),
            core::mem::size_of::<Superblock>(),
        )
    };
    let mut block = [0u8; BLOCK_SIZE];
    block[..raw.len()].copy_from_slice(raw);
    dev.blocks[SUPERBLOCK_LBA as usize] = block;
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// Format a BIG image, fill it past LBA 1024 with a filler file, then
/// write `hi.bin` (2 blocks) whose data lands in the second CRC block's
/// range. Returns (hi node id, hi first LBA, hi payload).
fn big_image_with_high_file(dev: &mut VecBlockDev) -> (u32, u32, Vec<u8>) {
    crate::mkfs::format(dev).expect("mkfs 1200 blocks");
    let mut fs = Fs::open(dev).expect("open 1200-block image");
    assert_eq!(fs.layout().crc_table_blocks, 2);
    let filler = fs.create_file(ROOT_NODE_ID, b"filler.bin").expect("create filler");
    let filler_bytes = pattern(1010 * BLOCK_SIZE, 7);
    let n = fs.write_at(filler, 0, &filler_bytes).expect("write filler");
    assert_eq!(n as usize, filler_bytes.len());

    let hi = fs.create_file(ROOT_NODE_ID, b"hi.bin").expect("create hi");
    let payload = pattern(2 * BLOCK_SIZE, 0x5A);
    fs.write_at(hi, 0, &payload).expect("write hi");
    let node = fs.read_node(hi).expect("read hi node");
    assert_eq!(node.extent_count, 1);
    let lba = node.extents[0].block;
    assert!(
        lba > CRC_ENTRIES_PER_BLOCK,
        "hi.bin must live past LBA 1024 (got {lba})"
    );
    (hi, lba, payload)
}

fn assert_clean(report: &crate::fsck::FsckReport) {
    assert_eq!(report.leaked_blocks, 0, "leaked");
    assert_eq!(report.missing_blocks, 0, "missing");
    assert_eq!(report.orphan_nodes, 0, "orphans");
    assert_eq!(report.bad_extents, 0, "bad extents");
    assert_eq!(report.block_crc_mismatch, 0, "crc mismatch");
    assert_eq!(report.link_count_mismatch, 0, "link count");
}

// ------------------------------------------------------------------
// Pure layout math
// ------------------------------------------------------------------

#[test]
fn layout_constants() {
    assert_eq!(CRC_ENTRIES_PER_BLOCK, 1024);
    assert_eq!(MAX_CRC_TABLE_BLOCKS, 32);
    assert_eq!(MAX_TOTAL_BLOCKS, 32768);
    assert_eq!((MAX_TOTAL_BLOCKS as usize) * BLOCK_SIZE, 128 * 1024 * 1024);
}

#[test]
fn layout_256k_and_4m_keep_exact_v9_offsets() {
    for total in [MIN_TOTAL_BLOCKS, 64, 1000, CRC_ENTRIES_PER_BLOCK] {
        let l = DiskLayout::for_total_blocks(total).expect("compat layout");
        assert_eq!(l.total_blocks, total);
        assert_eq!(l.crc_table_lba, 2);
        assert_eq!(l.crc_table_blocks, 1);
        assert_eq!(l.node_table_lba, 3);
        assert_eq!(l.node_table_blocks, NODE_TABLE_BLOCKS);
        assert_eq!(l.journal_lba, 7);
        assert_eq!(l.journal_blocks, JOURNAL_BLOCKS);
        assert_eq!(l.snapshot_lba, 15);
        assert_eq!(l.snapshot_blocks, 7);
        assert_eq!(l.data_lba, 22);
        assert_eq!(l.node_table_lba, COMPAT_NODE_TABLE_LBA);
        assert_eq!(l.journal_lba, COMPAT_JOURNAL_LBA);
        assert_eq!(l.snapshot_lba, COMPAT_SNAPSHOT_LBA);
        assert_eq!(l.snapshot_blocks, COMPAT_SNAPSHOT_BLOCKS);
        assert_eq!(l.data_lba, COMPAT_DATA_LBA);
    }
}

#[test]
fn layout_4m_plus_one_block_gets_two_crc_blocks() {
    let l = DiskLayout::for_total_blocks(1025).expect("1025");
    assert_eq!(l.crc_table_blocks, 2);
    assert_eq!(l.node_table_lba, 4);
    assert_eq!(l.journal_lba, 8);
    assert_eq!(l.snapshot_lba, 16);
    assert_eq!(l.snapshot_blocks, 8);
    assert_eq!(l.data_lba, 24);
    assert_eq!(l.crc_table_end(), 4);
    assert!(l.is_crc_table_lba(2) && l.is_crc_table_lba(3) && !l.is_crc_table_lba(4));
    assert!(l.is_journal_lba(8) && l.is_journal_lba(15) && !l.is_journal_lba(16));
    assert!(l.is_snapshot_lba(16) && l.is_snapshot_lba(23) && !l.is_snapshot_lba(24));
    assert_eq!(l.snapshot_node_table_offset(), 4);
}

#[test]
fn layout_16m_and_128m() {
    let l = DiskLayout::for_total_blocks(4096).expect("16 MiB");
    assert_eq!(l.crc_table_blocks, 4);
    assert_eq!(l.node_table_lba, 6);
    assert_eq!(l.journal_lba, 10);
    assert_eq!(l.snapshot_lba, 18);
    assert_eq!(l.snapshot_blocks, 10);
    assert_eq!(l.data_lba, 28);

    let l = DiskLayout::for_total_blocks(MAX_TOTAL_BLOCKS).expect("128 MiB");
    assert_eq!(l.crc_table_blocks, 32);
    assert_eq!(l.node_table_lba, 34);
    assert_eq!(l.journal_lba, 38);
    assert_eq!(l.snapshot_lba, 46);
    assert_eq!(l.snapshot_blocks, 38);
    assert_eq!(l.data_lba, 84);
    // Every CRC-table block boundary maps to the expected count.
    for total in [1024u32, 1025, 2048, 2049, 31 * 1024 + 1, 32767] {
        let l = DiskLayout::for_total_blocks(total).expect("in range");
        assert_eq!(l.crc_table_blocks, total.div_ceil(1024));
        assert!(l.data_lba < total);
    }
}

#[test]
fn layout_rejects_oversized_and_too_small() {
    assert!(DiskLayout::for_total_blocks(MAX_TOTAL_BLOCKS + 1).is_none());
    assert!(DiskLayout::for_total_blocks(u32::MAX).is_none());
    assert!(DiskLayout::for_total_blocks(0).is_none());
    assert!(DiskLayout::for_total_blocks(MIN_TOTAL_BLOCKS - 1).is_none());
    assert!(DiskLayout::for_total_blocks(22).is_none());
    assert!(DiskLayout::for_total_blocks(23).is_some());
}

// ------------------------------------------------------------------
// CrcTable mechanics
// ------------------------------------------------------------------

#[test]
fn crc_table_dirty_mask_flushes_only_changed_blocks() {
    let mut dev = VecBlockDev::new(64);
    dev.blocks[CRC_TABLE_LBA as usize] = [0xEE; BLOCK_SIZE];
    let mut t = CrcTable::load(&dev, 3).expect("load 3 crc blocks");
    assert_eq!(t.crc_blocks(), 3);
    assert_eq!(t.entries(), 3 * 1024);
    assert_eq!(t.dirty_count(), 0);
    assert_eq!(t.get(3 * 1024), None);

    // Scribble block 0 on disk behind the table's back: a flush that
    // only touches dirty blocks must leave it alone.
    dev.blocks[CRC_TABLE_LBA as usize] = [0x11; BLOCK_SIZE];
    t.set(1500, 0xDEAD_BEEF);
    assert_eq!(t.dirty_count(), 1);
    t.set(1500, 0xDEAD_BEEF); // idempotent
    assert_eq!(t.dirty_count(), 1);
    t.set(3 * 1024, 1); // out of range: no-op
    assert_eq!(t.dirty_count(), 1);
    assert!(t.flush(&mut dev).is_ok(), "flush");
    assert_eq!(t.dirty_count(), 0);
    assert_eq!(dev.blocks[CRC_TABLE_LBA as usize], [0x11; BLOCK_SIZE]);
    let off = (1500 - 1024) * 4;
    assert_eq!(
        &dev.blocks[(CRC_TABLE_LBA + 1) as usize][off..off + 4],
        &0xDEAD_BEEFu32.to_le_bytes()
    );
    assert_eq!(dev.blocks[(CRC_TABLE_LBA + 2) as usize], [0u8; BLOCK_SIZE]);
}

#[test]
fn crc_table_materialise_dirty_never_drops_or_overflows() {
    let dev = VecBlockDev::new(64);
    let mut t = CrcTable::load(&dev, 4).expect("load");
    t.set(10, 1); // block 0
    t.set(1024 + 10, 2); // block 1
    t.set(3 * 1024 + 10, 3); // block 3
    let empty: &[u8] = &[];
    let mut two: [(u32, &[u8]); 2] = [(0, empty); 2];
    assert!(
        t.materialise_dirty(&mut two).is_none(),
        "3 dirty blocks must not fit 2 slots"
    );
    let mut ops: [(u32, &[u8]); MAX_JOURNAL_OPS] = [(0, empty); MAX_JOURNAL_OPS];
    let n = t.materialise_dirty(&mut ops).expect("fits");
    assert_eq!(n, 3);
    assert_eq!(ops[0].0, CRC_TABLE_LBA);
    assert_eq!(ops[1].0, CRC_TABLE_LBA + 1);
    assert_eq!(ops[2].0, CRC_TABLE_LBA + 3);
    assert!(ops[..n].iter().all(|(_, b)| b.len() == BLOCK_SIZE));
    assert_eq!(&ops[1].1[40..44], &2u32.to_le_bytes());
    // Staging does not clear the mask; only a committed txn does.
    assert_eq!(t.dirty_count(), 3);
    t.mark_clean();
    assert_eq!(t.dirty_count(), 0);
}

#[test]
fn crc_table_rejects_invalid_block_counts() {
    let dev = VecBlockDev::new(64);
    assert!(CrcTable::load(&dev, 0).is_err());
    assert!(CrcTable::load(&dev, MAX_CRC_TABLE_BLOCKS + 1).is_err());
    assert!(CrcTable::fresh(0).is_err());
    let t = CrcTable::fresh(MAX_CRC_TABLE_BLOCKS).expect("32 blocks on the heap");
    assert_eq!(t.dirty_count(), 32);
}

// ------------------------------------------------------------------
// Real images
// ------------------------------------------------------------------

#[test]
fn mkfs_small_image_is_bit_identical_v9_layout() {
    let mut dev = VecBlockDev::new(1024);
    crate::mkfs::format(&mut dev).expect("mkfs 4 MiB");
    let sb = sb_of(&dev);
    assert_eq!(sb.total_blocks, 1024);
    assert_eq!(sb.crc_table_lba, 2);
    assert_eq!(sb.crc_table_blocks, 1);
    assert_eq!(sb.node_table_lba, 3);
    assert_eq!(sb.journal_lba, 7);
    assert_eq!(sb.snapshot_lba, 15);
    assert_eq!(sb.snapshot_blocks, 7);
    assert_eq!(sb.data_lba, 22);
    let fs = Fs::open(&mut dev).expect("open");
    assert_eq!(fs.layout().crc_table_blocks, 1);
}

#[test]
fn mkfs_big_image_writes_dynamic_layout() {
    let mut dev = VecBlockDev::new(BIG);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let sb = sb_of(&dev);
    let l = DiskLayout::for_total_blocks(BIG as u32).expect("layout");
    assert!(l.matches_superblock(&sb));
    assert_eq!(sb.crc_table_blocks, 2);
    assert_eq!(sb.data_lba, 24);
    // Both CRC-table blocks are bitmap-reserved and carry 0 entries
    // for themselves.
    let mut fs = Fs::open(&mut dev).expect("open");
    assert_eq!(fs.crc_table.get(2), Some(0));
    assert_eq!(fs.crc_table.get(3), Some(0));
    assert!(fs.bitmap.is_set(2) && fs.bitmap.is_set(3));
    assert!(fs.bitmap.is_set(sb.data_lba));
    assert!(!fs.bitmap.is_set(sb.data_lba + 1));
    let report = fs.fsck(false).expect("fsck fresh big image");
    assert_clean(&report);
}

#[test]
fn high_lba_file_roundtrip_persists_across_remount() {
    let mut dev = VecBlockDev::new(BIG);
    let (hi, lba, payload) = big_image_with_high_file(&mut dev);

    // The CRC entry for the high LBA lives in CRC-table block 1 and
    // must already be on disk (not just in memory).
    let off = ((lba - 1024) * 4) as usize;
    let on_disk = u32::from_le_bytes(
        dev.blocks[(CRC_TABLE_LBA + 1) as usize][off..off + 4]
            .try_into()
            .unwrap(),
    );
    assert_eq!(on_disk, crc32(&dev.blocks[lba as usize]));

    let mut fs = Fs::open(&mut dev).expect("remount");
    let mut buf = vec![0u8; payload.len()];
    let got = fs.read_at(hi, 0, &mut buf).expect("read hi after remount");
    assert_eq!(got as usize, payload.len());
    assert_eq!(buf, payload);
    let resolved = fs.lookup_path(b"/hi.bin").expect("lookup");
    assert_eq!(resolved.node_id, hi);

    // Filler spans the CRC block boundary (LBA 1023 -> 1024).
    let filler = fs.lookup_path(b"/filler.bin").expect("filler").node_id;
    let mut fb = vec![0u8; 1010 * BLOCK_SIZE];
    assert_eq!(fs.read_at(filler, 0, &mut fb).expect("read filler") as usize, fb.len());
    assert_eq!(fb, pattern(1010 * BLOCK_SIZE, 7));

    let report = fs.fsck(false).expect("fsck");
    assert_clean(&report);
}

#[test]
fn high_lba_corruption_detected_by_read_and_repaired_by_fsck() {
    let mut dev = VecBlockDev::new(BIG);
    let (hi, lba, payload) = big_image_with_high_file(&mut dev);
    dev.blocks[lba as usize][17] ^= 0x40;

    let mut fs = Fs::open(&mut dev).expect("open");
    let mut buf = vec![0u8; payload.len()];
    assert!(matches!(fs.read_at(hi, 0, &mut buf), Err(FsError::Corrupt)));
    let report = fs.fsck(false).expect("fsck detect");
    assert_eq!(report.block_crc_mismatch, 1);
    let report = fs.fsck(true).expect("fsck repair");
    assert_eq!(report.repaired, 1);
    let report = fs.fsck(false).expect("fsck after repair");
    assert_clean(&report);
    // Repair re-baselines the CRC to the (corrupted) bytes; the read
    // path no longer refuses them.
    let got = fs.read_at(hi, 0, &mut buf).expect("read after repair");
    assert_eq!(got as usize, payload.len());
    assert_ne!(buf, payload);
}

#[test]
fn fsck_flags_and_repairs_nonzero_entries_for_every_crc_table_lba() {
    let mut dev = VecBlockDev::new(BIG);
    crate::mkfs::format(&mut dev).expect("mkfs");
    // Entry for LBA 3 (the SECOND CRC-table block) lives in CRC block
    // 0 at byte 12: must be 0; plant garbage there.
    dev.blocks[CRC_TABLE_LBA as usize][12..16].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    let mut fs = Fs::open(&mut dev).expect("open");
    let report = fs.fsck(false).expect("fsck");
    assert_eq!(report.block_crc_mismatch, 1);
    fs.fsck(true).expect("repair");
    assert_eq!(fs.crc_table.get(3), Some(0));
    assert_clean(&fs.fsck(false).expect("clean"));
    drop(fs);
    assert_eq!(&dev.blocks[CRC_TABLE_LBA as usize][12..16], &[0u8; 4]);
}

#[test]
fn open_rejects_superblock_layout_tampering() {
    let mut dev = VecBlockDev::new(BIG);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let good = sb_of(&dev);
    type Tamper = fn(&mut Superblock);
    let tampers: [Tamper; 11] = [
        |sb| sb.crc_table_blocks = 1, // claims single CRC block
        |sb| sb.crc_table_blocks = 3,
        |sb| sb.crc_table_lba = 3,
        |sb| sb.node_table_lba = 3, // aliases CRC block 1
        |sb| sb.journal_lba = 7,    // compat journal = live node table
        |sb| sb.journal_blocks = 7,
        |sb| sb.snapshot_lba = 15, // overlaps journal
        |sb| sb.snapshot_blocks = 7,
        |sb| sb.data_lba = 22,                 // data inside snapshot slot
        |sb| sb.total_blocks = BIG as u32 + 1, // past the device
        |sb| sb.root_node = 1,
    ];
    for (i, tamper) in tampers.iter().enumerate() {
        let mut sb = good;
        tamper(&mut sb);
        put_sb_valid_crc(&mut dev, sb);
        assert!(
            matches!(Fs::open(&mut dev), Err(FsError::Invalid)),
            "tamper #{i} must be rejected"
        );
    }
    put_sb_valid_crc(&mut dev, good);
    assert!(Fs::open(&mut dev).is_ok());
}

#[test]
fn legacy_oversized_single_crc_block_image_still_mounts_at_4m_span() {
    // Pre-multi-block mkfs stamped total_blocks = device size even
    // past 1024 blocks while laying down the single-CRC-block layout.
    let mut dev = VecBlockDev::new(1024);
    crate::mkfs::format(&mut dev).expect("mkfs 1024");
    dev.blocks.resize(BIG, [0u8; BLOCK_SIZE]);
    let mut sb = sb_of(&dev);
    sb.total_blocks = BIG as u32;
    put_sb_valid_crc(&mut dev, sb);
    // The SB block changed; refresh its CRC-table entry like old mkfs.
    let sb_crc = crc32(&dev.blocks[0]);
    dev.blocks[CRC_TABLE_LBA as usize][0..4].copy_from_slice(&sb_crc.to_le_bytes());

    let mut fs = Fs::open(&mut dev).expect("legacy image mounts");
    assert_eq!(fs.layout().crc_table_blocks, 1);
    assert_eq!(fs.layout().total_blocks, 1024);
    assert_eq!(fs.superblock().total_blocks, 1024);
    let id = fs.create_file(ROOT_NODE_ID, b"legacy.txt").expect("create");
    fs.write_at(id, 0, b"still works").expect("write");
    let node = fs.read_node(id).expect("node");
    assert!(node.extents[0].block < 1024);
    assert_clean(&fs.fsck(false).expect("fsck legacy"));

    // A hybrid that ALSO moves a region is not the legacy shape.
    drop(fs);
    let mut sb = sb_of(&dev);
    sb.journal_lba = 8;
    put_sb_valid_crc(&mut dev, sb);
    assert!(matches!(Fs::open(&mut dev), Err(FsError::Invalid)));
}

#[test]
fn journal_targets_track_dynamic_journal_and_snapshot_ranges() {
    let mut dev = VecBlockDev::new(BIG);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let l = DiskLayout::for_total_blocks(BIG as u32).unwrap();
    let total = BIG as u32;
    for bad in [
        SUPERBLOCK_LBA,
        l.journal_lba,
        l.journal_end() - 1,
        l.snapshot_lba,
        l.snapshot_end() - 1,
        total,
        u32::MAX,
    ] {
        assert!(
            !journal::is_valid_journal_target(bad, &l, total),
            "{bad} must be refused"
        );
        let payload = [0xA5u8; BLOCK_SIZE];
        assert!(matches!(
            journal::apply(&mut dev, &l, 1, &[(bad, &payload)]),
            Err(FsError::Invalid)
        ));
    }
    // The compat journal / snapshot LBAs mean something else here:
    // LBA 7 is now ordinary node-table metadata (journalable), while
    // LBA 15 is now the LAST journal block (refused).
    assert!(journal::is_valid_journal_target(COMPAT_JOURNAL_LBA, &l, total));
    assert!(!journal::is_valid_journal_target(COMPAT_SNAPSHOT_LBA, &l, total));
    // Both CRC-table blocks and the first data block are legal targets.
    for ok in [CRC_TABLE_LBA, CRC_TABLE_LBA + 1, l.data_lba, total - 1] {
        assert!(journal::is_valid_journal_target(ok, &l, total), "{ok} must be accepted");
    }
}

#[test]
fn hostile_committed_descriptor_at_dynamic_journal_is_refused() {
    let mut dev = VecBlockDev::new(BIG);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let l = DiskLayout::for_total_blocks(BIG as u32).unwrap();
    let orig_snap = dev.blocks[l.snapshot_lba as usize];
    let hostile = [0xCCu8; BLOCK_SIZE];
    dev.blocks[(l.journal_lba + 1) as usize] = hostile;
    let mut desc = journal::JournalDescriptor::empty();
    desc.state = JOURNAL_STATE_COMMITTED;
    desc.txn_id = 9;
    desc.op_count = 1;
    desc.targets[0] = l.snapshot_lba;
    desc.payload_crcs[0] = crc32(&hostile);
    let raw = unsafe {
        core::slice::from_raw_parts(
            (&desc as *const journal::JournalDescriptor).cast::<u8>(),
            core::mem::size_of::<journal::JournalDescriptor>(),
        )
    };
    desc.descriptor_crc = crc32(raw);
    let raw = unsafe {
        core::slice::from_raw_parts(
            (&desc as *const journal::JournalDescriptor).cast::<u8>(),
            core::mem::size_of::<journal::JournalDescriptor>(),
        )
    };
    dev.blocks[l.journal_lba as usize] = [0u8; BLOCK_SIZE];
    dev.blocks[l.journal_lba as usize][..raw.len()].copy_from_slice(raw);
    assert!(matches!(Fs::open(&mut dev), Err(FsError::Corrupt)));
    assert_eq!(dev.blocks[l.snapshot_lba as usize], orig_snap);
}

#[test]
fn multi_block_crc_journal_replay_rolls_forward_high_lba_update() {
    let mut dev = VecBlockDev::new(BIG);
    let (hi, lba, _old) = big_image_with_high_file(&mut dev);
    let l = DiskLayout::for_total_blocks(BIG as u32).unwrap();

    // Stage: new bytes for hi.bin's first block + the matching CRC
    // block 1 (the block covering LBAs 1024..2047), as one txn.
    let new_block = [0x3Cu8; BLOCK_SIZE];
    let mut crc_blk1 = dev.blocks[(CRC_TABLE_LBA + 1) as usize];
    let off = ((lba - 1024) * 4) as usize;
    crc_blk1[off..off + 4].copy_from_slice(&crc32(&new_block).to_le_bytes());
    journal::inject_committed_for_test(&mut dev, &l, 3, &[(lba, &new_block), (CRC_TABLE_LBA + 1, &crc_blk1)])
        .expect("inject committed txn");
    // Not applied yet: the target still holds the old bytes.
    assert_ne!(dev.blocks[lba as usize], new_block);
    assert_eq!(
        journal::peek_descriptor(&mut dev, l.journal_lba).unwrap().state,
        JOURNAL_STATE_COMMITTED
    );

    let mut fs = Fs::open(&mut dev).expect("open replays");
    let mut buf = [0u8; BLOCK_SIZE];
    assert_eq!(
        fs.read_at(hi, 0, &mut buf).expect("read replayed block"),
        BLOCK_SIZE as u32
    );
    assert_eq!(buf, new_block);
    assert_clean(&fs.fsck(false).expect("fsck after replay"));
    drop(fs);
    assert_eq!(journal::peek_descriptor(&mut dev, l.journal_lba).unwrap().state, 0);
}

#[test]
fn snapshot_create_mutate_restore_with_two_crc_blocks() {
    let mut dev = VecBlockDev::new(BIG);
    let (_hi, hi_lba, payload) = big_image_with_high_file(&mut dev);
    let l = DiskLayout::for_total_blocks(BIG as u32).unwrap();

    crate::snapshot::create(&mut dev, 42).expect("snapshot create");
    // Slot holds BOTH CRC-table blocks and the node table right after.
    let slot = l.snapshot_lba as usize;
    assert_eq!(dev.blocks[slot + 2], dev.blocks[2]);
    assert_eq!(dev.blocks[slot + 3], dev.blocks[3]);
    for i in 0..NODE_TABLE_BLOCKS as usize {
        assert_eq!(dev.blocks[slot + 4 + i], dev.blocks[l.node_table_lba as usize + i]);
    }

    {
        let mut fs = Fs::open(&mut dev).expect("open");
        assert_eq!(fs.superblock().snapshot_present, 1);
        fs.unlink(ROOT_NODE_ID, b"hi.bin").expect("unlink hi");
        // The freed high blocks stay pinned by the snapshot.
        let other = fs.create_file(ROOT_NODE_ID, b"other.bin").expect("create other");
        fs.write_at(other, 0, &[0x77u8; 2 * BLOCK_SIZE]).expect("write other");
        let node = fs.read_node(other).unwrap();
        let start = node.extents[0].block;
        assert!(start + node.extents[0].blocks <= hi_lba || start >= hi_lba + 2);
        assert!(fs.lookup_path(b"/hi.bin").is_err());
    }

    // A tampered snapshot SB is refused.
    dev.blocks[slot + SNAPSHOT_SB_OFFSET as usize][core::mem::offset_of!(Superblock, free_blocks)] ^= 1;
    assert!(matches!(crate::snapshot::restore(&mut dev), Err(FsError::Corrupt)));
    dev.blocks[slot + SNAPSHOT_SB_OFFSET as usize][core::mem::offset_of!(Superblock, free_blocks)] ^= 1;

    crate::snapshot::restore(&mut dev).expect("restore");
    let fs = Fs::open(&mut dev).expect("open after restore");
    let hi = fs.lookup_path(b"/hi.bin").expect("hi restored").node_id;
    let mut buf = vec![0u8; payload.len()];
    assert_eq!(
        fs.read_at(hi, 0, &mut buf).expect("read restored") as usize,
        payload.len()
    );
    assert_eq!(buf, payload);
    assert!(fs.lookup_path(b"/other.bin").is_err());
}

#[test]
fn snapshot_restore_recovers_when_live_superblock_is_corrupt() {
    let mut dev = VecBlockDev::new(BIG);
    let (_hi, _lba, payload) = big_image_with_high_file(&mut dev);
    crate::snapshot::create(&mut dev, 7).expect("create");
    // Break the live SB CRC: open fails, restore must still find the
    // slot by probing candidate CRC-table lengths.
    dev.blocks[SUPERBLOCK_LBA as usize][core::mem::offset_of!(Superblock, free_blocks)] ^= 1;
    assert!(matches!(Fs::open(&mut dev), Err(FsError::Corrupt)));
    crate::snapshot::restore(&mut dev).expect("restore via probe");
    let fs = Fs::open(&mut dev).expect("open after restore");
    let hi = fs.lookup_path(b"/hi.bin").expect("hi").node_id;
    let mut buf = vec![0u8; payload.len()];
    fs.read_at(hi, 0, &mut buf).expect("read");
    assert_eq!(buf, payload);
}

// ------------------------------------------------------------------
// FFI surface on a multi-CRC-block image
// ------------------------------------------------------------------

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
fn ffi_journal_helpers_use_superblock_layout() {
    let mut backing = VecBlockDev::new(BIG);
    let desc = crate::ffi::DuetFsDevice {
        cookie: (&mut backing as *mut VecBlockDev).cast(),
        block_count: BIG as u32,
        read_only: 0,
        read: Some(vec_read),
        write: Some(vec_write),
        flush: Some(crate::test_support::noop_flush),
        ..crate::ffi::DuetFsDevice::NONE
    };
    let l = DiskLayout::for_total_blocks(BIG as u32).unwrap();
    let payload = [0x99u8; BLOCK_SIZE];
    unsafe {
        assert_eq!(crate::ffi::duetfs_mkfs(&desc), 0);
        assert_eq!(crate::ffi::duetfs_probe(&desc), 1);
        assert_eq!(crate::ffi::duetfs_journal_state(&desc), 0);
        for bad in [l.journal_lba, l.journal_end() - 1, l.snapshot_lba, l.snapshot_end() - 1] {
            assert_eq!(
                crate::ffi::duetfs_journal_apply(&desc, bad, payload.as_ptr()),
                1,
                "FFI journal_apply must refuse {bad}"
            );
            assert_eq!(
                crate::ffi::duetfs_journal_inject_for_test(&desc, bad, payload.as_ptr()),
                1
            );
        }
        // A free data block past LBA 1024 is a legal raw target.
        let tail = BIG as u32 - 1;
        assert_eq!(crate::ffi::duetfs_journal_apply(&desc, tail, payload.as_ptr()), 0);
        assert_eq!(crate::ffi::duetfs_journal_state(&desc), 0);
        assert_eq!(crate::ffi::duetfs_probe(&desc), 1);
    }
    assert_eq!(backing.blocks[BIG - 1], payload);

    // Tamper the SB layout (valid CRC): every SB-reading FFI refuses.
    let mut sb = sb_of(&backing);
    sb.journal_lba = COMPAT_JOURNAL_LBA;
    put_sb_valid_crc(&mut backing, sb);
    let desc = crate::ffi::DuetFsDevice {
        cookie: (&mut backing as *mut VecBlockDev).cast(),
        block_count: BIG as u32,
        read_only: 0,
        read: Some(vec_read),
        write: Some(vec_write),
        flush: Some(crate::test_support::noop_flush),
        ..crate::ffi::DuetFsDevice::NONE
    };
    unsafe {
        assert_eq!(crate::ffi::duetfs_probe(&desc), 0);
        assert_eq!(crate::ffi::duetfs_journal_state(&desc), u32::MAX);
        assert_eq!(
            crate::ffi::duetfs_journal_apply(&desc, BIG as u32 - 2, payload.as_ptr()),
            1
        );
    }
}

#[test]
fn ffi_probe_reads_only_block_zero_and_fast_rejects_blank() {
    struct CountingDev {
        blocks: Vec<[u8; BLOCK_SIZE]>,
        reads: Vec<u32>,
        writes: u32,
    }
    unsafe extern "C" fn counting_read(cookie: *mut core::ffi::c_void, lba: u32, dst: *mut u8) -> i32 {
        let dev = unsafe { &mut *(cookie as *mut CountingDev) };
        dev.reads.push(lba);
        if (lba as usize) >= dev.blocks.len() {
            return -1;
        }
        unsafe { core::ptr::copy_nonoverlapping(dev.blocks[lba as usize].as_ptr(), dst, BLOCK_SIZE) };
        0
    }
    unsafe extern "C" fn counting_write(cookie: *mut core::ffi::c_void, lba: u32, src: *const u8) -> i32 {
        let dev = unsafe { &mut *(cookie as *mut CountingDev) };
        dev.writes += 1;
        if (lba as usize) >= dev.blocks.len() {
            return -1;
        }
        unsafe { core::ptr::copy_nonoverlapping(src, dev.blocks[lba as usize].as_mut_ptr(), BLOCK_SIZE) };
        0
    }

    // 1. Blank 64-block disk: probe reads ONLY block 0, writes nothing, returns 0.
    let mut blank = CountingDev {
        blocks: vec![[0u8; BLOCK_SIZE]; 64],
        reads: Vec::new(),
        writes: 0,
    };
    let desc_blank = crate::ffi::DuetFsDevice {
        cookie: (&mut blank as *mut CountingDev).cast(),
        block_count: 64,
        read_only: 0,
        read: Some(counting_read),
        write: Some(counting_write),
        flush: Some(crate::test_support::noop_flush),
        ..crate::ffi::DuetFsDevice::NONE
    };
    unsafe {
        assert_eq!(crate::ffi::duetfs_probe(&desc_blank), 0);
    }
    assert_eq!(blank.reads, vec![0]);
    assert_eq!(blank.writes, 0);

    // 2. Undersized disk (< MIN_TOTAL_BLOCKS): probe returns 0 with ZERO reads.
    blank.reads.clear();
    let desc_tiny = crate::ffi::DuetFsDevice {
        cookie: (&mut blank as *mut CountingDev).cast(),
        block_count: 8,
        read_only: 0,
        read: Some(counting_read),
        write: Some(counting_write),
        flush: Some(crate::test_support::noop_flush),
        ..crate::ffi::DuetFsDevice::NONE
    };
    unsafe {
        assert_eq!(crate::ffi::duetfs_probe(&desc_tiny), 0);
    }
    assert!(blank.reads.is_empty());

    // 3. Formatted DuetFS disk: probe returns 1 and reads ONLY block 0 (never writes).
    unsafe {
        assert_eq!(crate::ffi::duetfs_mkfs(&desc_blank), 0);
    }
    blank.reads.clear();
    blank.writes = 0;
    unsafe {
        assert_eq!(crate::ffi::duetfs_probe(&desc_blank), 1);
    }
    assert_eq!(blank.reads, vec![0]);
    assert_eq!(blank.writes, 0);
}
