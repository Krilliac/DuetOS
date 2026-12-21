// Hosted tests for multi-block transfers (BlockDevice::read_blocks /
// write_blocks) through the FFI, and for the CRC32 implementation:
//   - a contiguous 256 KiB read or write takes 64 KiB per device call;
//   - every offset / length / extent shape reads back byte-exact whether the
//     device offers runs, refuses large ones or offers none;
//   - a bad block inside a run is reported and its bytes are not returned;
//   - a read-only journal overlay shows through a run.

use alloc::vec::Vec;

use crate::crc32::crc32;
use crate::ffi::{duetfs_read_file, duetfs_truncate, DuetFsDevice};
use crate::format::{BLOCK_SIZE, CRC_ENTRIES_PER_BLOCK, CRC_TABLE_LBA, NODE_KIND_FILE, ROOT_NODE_ID};
use crate::fs::Fs;
use crate::journal;
use crate::meta_lock::MetaLockGuard;
use crate::mount_cache_tests::{create, pattern, stat, write, Medium, STATUS_OK};
use crate::test_support::VecBlockDev;

const STATUS_CORRUPT: u32 = 13;
const KIB_256: usize = 256 * 1024;

fn read(desc: &DuetFsDevice, id: u32, offset: usize, buf: &mut [u8]) -> (u32, usize) {
    let mut n = 0usize;
    let st = unsafe { duetfs_read_file(desc, id, offset as u32, buf.as_mut_ptr().cast(), buf.len(), &mut n) };
    (st, n)
}

#[test]
fn contiguous_256_kib_moves_in_64_kib_calls() {
    let _hold = MetaLockGuard::acquire().expect("lock");
    let m = Medium::formatted(1024);
    let d = m.desc(0x1_0000_0020);
    let (_, id) = create(&d, "/big", NODE_KIND_FILE);
    let data = pattern(KIB_256, 5);

    m.writes.set(0);
    assert_eq!(write(&d, id, 0, &data), STATUS_OK);
    let writes = m.writes.get();
    m.reads.set(0);
    let mut back = alloc::vec![0u8; KIB_256];
    assert_eq!(read(&d, id, 0, &mut back), (STATUS_OK, KIB_256));
    let reads = m.reads.get();
    std::println!("duetfs: 256 KiB: {reads} read calls, {writes} write calls (journal included)");
    assert!(back == data);
    assert!(reads <= 4, "{reads} read calls");
    assert!(writes <= 30, "{writes} write calls");
}

#[test]
fn every_run_shape_is_byte_exact() {
    let _hold = MetaLockGuard::acquire().expect("lock");
    for max_run in [16u32, 7, 0] {
        let m = Medium::formatted(1024);
        m.max_run.set(max_run);
        let d = m.desc(0x1_0000_0030 + max_run as u64);
        // Two files grown in turns, then one overwritten in the middle:
        // several extents, with holes in the free space between them.
        let (_, a) = create(&d, "/a", NODE_KIND_FILE);
        let (_, b) = create(&d, "/b", NODE_KIND_FILE);
        let mut want: Vec<u8> = Vec::new();
        for (i, len) in [70_000usize, 4096, 123, 150_000, 8191].into_iter().enumerate() {
            let part = pattern(len, i as u8);
            assert_eq!(write(&d, a, want.len() as u32, &part), STATUS_OK);
            assert_eq!(write(&d, b, (i * 9000) as u32, &pattern(9000, 77)), STATUS_OK);
            want.extend_from_slice(&part);
        }
        for (at, len) in [(5000usize, 90_000usize), (0, 4096), (65_536, 65_536), (200_001, 1)] {
            let part = pattern(len, 0xA5);
            assert_eq!(write(&d, a, at as u32, &part), STATUS_OK);
            want[at..at + len].copy_from_slice(&part);
        }
        assert_eq!(unsafe { duetfs_truncate(&d, a, want.len() as u32 - 10) }, STATUS_OK);
        want.truncate(want.len() - 10);

        let mut rng = 12345u32;
        let mut next = |bound: usize| {
            rng = rng.wrapping_mul(1_103_515_245).wrapping_add(12345);
            (rng >> 8) as usize % bound
        };
        for round in 0..400 {
            let (mut off, mut len) = (next(want.len() + 5000), 1 + next(140_000));
            if round % 4 == 0 {
                off &= !(BLOCK_SIZE - 1);
            }
            if round % 3 == 0 {
                len = len.next_multiple_of(BLOCK_SIZE);
            }
            let mut buf = alloc::vec![0xEEu8; len + 1];
            let (st, n) = read(&d, a, off, &mut buf[..len]);
            let expect = if off >= want.len() {
                &[][..]
            } else {
                &want[off..want.len().min(off + len)]
            };
            assert_eq!((st, n), (STATUS_OK, expect.len()), "max_run {max_run} at {off}+{len}");
            assert!(buf[..n] == *expect, "max_run {max_run} at {off}+{len}");
            assert_eq!(buf[len], 0xEE);
        }
        // The same bytes through a plain mount of the medium.
        let mut dev = VecBlockDev {
            blocks: m.blocks.borrow().clone(),
            read_only: false,
        };
        let mut fs = Fs::open(&mut dev).expect("open");
        let mut all = alloc::vec![0u8; want.len()];
        assert_eq!(fs.read_at(a, 0, &mut all).expect("read") as usize, want.len());
        assert!(all == want);
        let rep = fs.fsck(false).expect("fsck");
        assert_eq!(
            (rep.missing_blocks, rep.block_crc_mismatch, rep.leaked_blocks),
            (0, 0, 0)
        );
    }
}

#[test]
fn a_bad_block_inside_a_run_is_reported_and_not_returned() {
    let _hold = MetaLockGuard::acquire().expect("lock");
    let m = Medium::formatted(1024);
    let d = m.desc(0x1_0000_0050);
    let (_, id) = create(&d, "/f", NODE_KIND_FILE);
    let data = pattern(KIB_256, 3);
    assert_eq!(write(&d, id, 0, &data), STATUS_OK);
    let bad = {
        let blocks = m.blocks.borrow();
        let want = &data[21 * BLOCK_SIZE..22 * BLOCK_SIZE];
        blocks.iter().position(|b| b[..] == *want).expect("block 21")
    };
    m.blocks.borrow_mut()[bad] = [0xBD; BLOCK_SIZE];
    let mut buf = alloc::vec![0u8; KIB_256];
    assert_eq!(read(&d, id, 0, &mut buf), (STATUS_CORRUPT, 0));
    assert!(
        !buf.windows(64).any(|w| w == [0xBD; 64]),
        "bytes of the bad block returned"
    );
    // Blocks on either side of it still read.
    let tail = 22 * BLOCK_SIZE;
    assert_eq!(read(&d, id, tail, &mut buf[tail..]), (STATUS_OK, KIB_256 - tail));
    assert!(buf[tail..] == data[tail..]);
    assert_eq!(read(&d, id, 0, &mut buf[..21 * BLOCK_SIZE]).0, STATUS_OK);
    // A device error inside a run is an error too, not zeros.
    m.blocks.borrow_mut().truncate(bad);
    assert_ne!(read(&d, id, 0, &mut buf).0, STATUS_OK);
}

#[test]
fn a_journal_overlay_shows_through_a_run() {
    let _hold = MetaLockGuard::acquire().expect("lock");
    let mut dev = VecBlockDev::new(1024);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let mut want = pattern(KIB_256, 8);
    let (id, layout, first) = {
        let mut fs = Fs::open(&mut dev).expect("open");
        let id = fs.create_file(ROOT_NODE_ID, b"f").expect("create");
        fs.write_at(id, 0, &want).expect("write");
        (id, fs.layout, fs.read_node(id).expect("node").extents[0].block)
    };
    // A committed, unapplied txn that replaces block 9 of the file.
    let new = [0x42u8; BLOCK_SIZE];
    let lba = first + 9;
    assert!(lba < CRC_ENTRIES_PER_BLOCK);
    let mut crcs = dev.blocks[CRC_TABLE_LBA as usize];
    crcs[lba as usize * 4..][..4].copy_from_slice(&crc32(&new).to_le_bytes());
    journal::inject_committed_for_test(&mut dev, &layout, 1, &[(lba, &new), (CRC_TABLE_LBA, &crcs)]).expect("inject");
    want[9 * BLOCK_SIZE..10 * BLOCK_SIZE].copy_from_slice(&new);

    let m = Medium::from_blocks(dev.blocks);
    let d = DuetFsDevice {
        read_only: 1,
        ..m.desc(0x1_0000_0060)
    };
    assert_eq!(stat(&d, "/f").0, STATUS_OK);
    let mut buf = alloc::vec![0u8; KIB_256];
    assert_eq!(read(&d, id, 0, &mut buf), (STATUS_OK, KIB_256));
    assert!(buf == want);
}

/// The byte-at-a-time table algorithm crc32.rs used until 2026-12-21.
fn crc32_bytewise(bytes: &[u8]) -> u32 {
    let mut c = u32::MAX;
    for &b in bytes {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
        }
    }
    !c
}

#[test]
fn crc32_matches_the_bytewise_algorithm_for_any_length_and_alignment() {
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32(b""), 0);
    let data = pattern(20_000, 0x5C);
    for len in 0..100 {
        for start in 0..9 {
            let part = &data[start..start + len];
            assert_eq!(crc32(part), crc32_bytewise(part), "{start}+{len}");
        }
    }
    let mut rng = 99u32;
    for _ in 0..300 {
        rng = rng.wrapping_mul(1_103_515_245).wrapping_add(12345);
        let start = (rng >> 8) as usize % 5000;
        let len = (rng >> 12) as usize % 15_000;
        let part = &data[start..start + len];
        assert_eq!(crc32(part), crc32_bytewise(part), "{start}+{len}");
    }
}
