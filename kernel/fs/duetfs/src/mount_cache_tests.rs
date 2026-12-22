// Hosted tests for the mount state DuetFS keeps between FFI calls
// (mount_cache.rs), through the FFI, on a counting device:
//   - one open plus 100 stats on a full-size volume costs under 40 reads;
//   - a cached device behaves exactly like an uncached one: the same random
//     operations give the same statuses and the same bytes on the media;
//   - the state is dropped on a new identity, format, fsck, snapshot
//     restore, another device, and any failed transaction;
//   - a volume overwritten behind the cache is not written to;
//   - power cut: every prefix of the write log of a create, a rename and an
//     overwrite mounts and shows the old or the new state.
//
// The cache is one global slot, so each test holds the metadata lock for its
// whole run (re-entrant on its own thread): no other test's FFI call can
// evict the slot halfway.

use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use core::ffi::c_void;
use std::string::String;

use crate::crc32::crc32;
use crate::ffi::{
    duetfs_create_path, duetfs_forget_mounts, duetfs_fsck, duetfs_link, duetfs_lookup, duetfs_mkfs, duetfs_read_file,
    duetfs_rename, duetfs_set_mode_path, duetfs_snapshot_create, duetfs_snapshot_restore, duetfs_truncate,
    duetfs_unlink_path, duetfs_write_at, duetfs_xattr_set, DuetFsDevice, DuetFsFsckReport, DuetFsLookupResult,
};
use crate::format::{BLOCK_SIZE, DIRENT_SLOTS_PER_BLOCK, NODE_KIND_DIR, NODE_KIND_FILE, ROOT_NODE_ID, SUPERBLOCK_LBA};
use crate::fs::{Fs, FS_OPENS};
use crate::journal;
use crate::meta_lock::{set_refuse_for_test, MetaLockGuard};
use crate::test_support::VecBlockDev;

pub(crate) const STATUS_OK: u32 = 0;
const STATUS_NOT_FOUND: u32 = 2;
const STATUS_NO_SPACE_DATA: u32 = 8;

/// What `Medium::racing_store` stores.
pub(crate) const RACING_BYTE: u8 = 0xEE;

pub(crate) type Block = [u8; BLOCK_SIZE];

/// In-memory medium that counts device calls, logs writes and fails on demand.
pub(crate) struct Medium {
    pub(crate) blocks: RefCell<Vec<Block>>,
    pub(crate) reads: Cell<u64>,
    pub(crate) writes: Cell<u64>,
    /// Largest multi-block call it accepts; 0 = offers none.
    pub(crate) max_run: Cell<u32>,
    log: RefCell<Option<Vec<(u32, Block)>>>,
    /// Writes and flushes still allowed before every later one fails.
    budget: Cell<Option<u64>>,
    /// `(start, bytes)` of a caller buffer someone else keeps storing to: each
    /// block write first changes one byte of every page of it.
    pub(crate) racing_store: Cell<Option<(*mut u8, usize)>>,
    /// The next single-block read of this block arrives with one bit wrong.
    flip_once: Cell<Option<u32>>,
    /// Runs once, inside the next multi-block read.
    in_read_many: Cell<Option<fn(&Medium)>>,
}

impl Medium {
    pub(crate) fn from_blocks(blocks: Vec<Block>) -> Self {
        Self {
            blocks: RefCell::new(blocks),
            reads: Cell::new(0),
            writes: Cell::new(0),
            max_run: Cell::new(16),
            log: RefCell::new(None),
            budget: Cell::new(None),
            racing_store: Cell::new(None),
            flip_once: Cell::new(None),
            in_read_many: Cell::new(None),
        }
    }

    pub(crate) fn formatted(count: usize) -> Self {
        let mut dev = VecBlockDev::new(count);
        crate::mkfs::format(&mut dev).expect("mkfs");
        Self::from_blocks(dev.blocks)
    }

    pub(crate) fn desc(&self, cache_id: u64) -> DuetFsDevice {
        DuetFsDevice {
            cookie: (self as *const Self).cast_mut().cast::<c_void>(),
            block_count: self.blocks.borrow().len() as u32,
            read_only: 0,
            read: Some(read_cb),
            write: Some(write_cb),
            flush: Some(flush_cb),
            cache_id,
            read_many: (self.max_run.get() != 0).then_some(read_many_cb as _),
            write_many: (self.max_run.get() != 0).then_some(write_many_cb as _),
        }
    }

    fn spend(&self) -> bool {
        match self.budget.get() {
            Some(0) => false,
            Some(n) => {
                self.budget.set(Some(n - 1));
                true
            }
            None => true,
        }
    }
}

unsafe extern "C" fn read_cb(cookie: *mut c_void, lba: u32, dst: *mut u8) -> i32 {
    let m = unsafe { &*(cookie as *const Medium) };
    m.reads.set(m.reads.get() + 1);
    let blocks = m.blocks.borrow();
    let Some(src) = blocks.get(lba as usize) else {
        return -1;
    };
    unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), dst, BLOCK_SIZE) };
    if m.flip_once.get() == Some(lba) {
        m.flip_once.set(None);
        unsafe { *dst.add(9) ^= 0x10 };
    }
    0
}

unsafe extern "C" fn read_many_cb(cookie: *mut c_void, lba: u32, count: u32, dst: *mut u8) -> i32 {
    let m = unsafe { &*(cookie as *const Medium) };
    m.reads.set(m.reads.get() + 1);
    if let Some(hook) = m.in_read_many.take() {
        hook(m);
    }
    let blocks = m.blocks.borrow();
    let Some(src) = blocks.get(lba as usize..(lba + count) as usize) else {
        return -1;
    };
    if count > m.max_run.get() {
        return -1;
    }
    for (i, block) in src.iter().enumerate() {
        unsafe { core::ptr::copy_nonoverlapping(block.as_ptr(), dst.add(i * BLOCK_SIZE), BLOCK_SIZE) };
    }
    0
}

/// One call, but the blocks land one by one: a cut or failure can fall
/// between any two of them.
unsafe extern "C" fn write_many_cb(cookie: *mut c_void, lba: u32, count: u32, src: *const u8) -> i32 {
    let m = unsafe { &*(cookie as *const Medium) };
    m.writes.set(m.writes.get() + 1);
    if count > m.max_run.get() {
        return -1;
    }
    let calls = m.writes.get();
    for i in 0..count {
        if unsafe { write_cb(cookie, lba + i, src.add(i as usize * BLOCK_SIZE)) } != 0 {
            return -1;
        }
    }
    m.writes.set(calls);
    0
}

unsafe extern "C" fn write_cb(cookie: *mut c_void, lba: u32, src: *const u8) -> i32 {
    let m = unsafe { &*(cookie as *const Medium) };
    m.writes.set(m.writes.get() + 1);
    if !m.spend() {
        return -1;
    }
    if let Some((page, bytes)) = m.racing_store.get() {
        for at in (0..bytes).step_by(BLOCK_SIZE) {
            unsafe { core::ptr::write_volatile(page.add(at), RACING_BYTE) };
        }
    }
    let mut block = [0u8; BLOCK_SIZE];
    unsafe { core::ptr::copy_nonoverlapping(src, block.as_mut_ptr(), BLOCK_SIZE) };
    let mut blocks = m.blocks.borrow_mut();
    let Some(dst) = blocks.get_mut(lba as usize) else {
        return -1;
    };
    *dst = block;
    if let Some(log) = m.log.borrow_mut().as_mut() {
        log.push((lba, block));
    }
    0
}

unsafe extern "C" fn flush_cb(cookie: *mut c_void) -> i32 {
    let m = unsafe { &*(cookie as *const Medium) };
    if m.spend() {
        0
    } else {
        -1
    }
}

pub(crate) fn cstr(path: &str) -> Vec<u8> {
    let mut p = path.as_bytes().to_vec();
    p.push(0);
    p
}

pub(crate) fn stat(desc: &DuetFsDevice, path: &str) -> (u32, DuetFsLookupResult) {
    let mut lr = DuetFsLookupResult {
        kind: 0,
        node_id: 0,
        size_bytes: 0,
        child_count: 0,
        mode: 0,
    };
    let p = cstr(path);
    let st = unsafe { duetfs_lookup(desc, p.as_ptr(), p.len(), &mut lr) };
    (st, lr)
}

pub(crate) fn create(desc: &DuetFsDevice, path: &str, kind: u32) -> (u32, u32) {
    let p = cstr(path);
    let mut id = 0u32;
    let st = unsafe { duetfs_create_path(desc, p.as_ptr(), p.len(), kind, &mut id) };
    (st, id)
}

pub(crate) fn write(desc: &DuetFsDevice, id: u32, offset: u32, data: &[u8]) -> u32 {
    let mut n = 0usize;
    unsafe { duetfs_write_at(desc, id, offset, data.as_ptr().cast(), data.len(), &mut n) }
}

fn rename(desc: &DuetFsDevice, from: &str, to: &str) -> u32 {
    let (a, b) = (cstr(from), cstr(to));
    unsafe { duetfs_rename(desc, a.as_ptr(), a.len(), b.as_ptr(), b.len()) }
}

/// Every root entry with its contents, read by a fresh, uncached mount of a
/// copy of `blocks` (which replays the journal, as at boot).
fn view(blocks: &[Block]) -> Vec<(String, Vec<u8>)> {
    let mut dev = VecBlockDev {
        blocks: blocks.to_vec(),
        read_only: false,
    };
    let mut fs = Fs::open(&mut dev).expect("the volume must mount");
    let mut entries = Vec::new();
    fs.readdir(ROOT_NODE_ID, 0, usize::MAX, |e| {
        let name = String::from_utf8_lossy(&e.name[..e.name_len as usize]).into_owned();
        entries.push((name, e.node_id, e.kind, e.size_bytes));
    })
    .expect("readdir");
    let mut out = Vec::new();
    for (name, id, kind, size) in entries {
        let mut data = alloc::vec![0u8; size as usize];
        if kind == NODE_KIND_FILE && size > 0 {
            assert_eq!(fs.read_at(id, 0, &mut data).expect("read"), size);
        } else {
            data.clear();
        }
        out.push((name, data));
    }
    out.sort();
    let rep = fs.fsck(false).expect("fsck");
    assert_eq!((rep.missing_blocks, rep.bad_extents), (0, 0));
    // A create cut before its dirent leaves an unnamed node; nothing else
    // may disagree with its link count.
    assert!(rep.link_count_mismatch <= rep.orphan_nodes);
    out
}

pub(crate) fn pattern(len: usize, salt: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31) ^ (i >> 8) as u8 ^ ((i >> 16) as u8).wrapping_mul(97) ^ salt)
        .collect()
}

#[test]
fn one_open_and_100_stats_on_a_full_size_volume_stay_under_40_reads() {
    let _hold = MetaLockGuard::acquire().expect("lock");
    let m = Medium::formatted(32768); // 128 MiB: 32 CRC-table blocks
    let seed = m.desc(0);
    for i in 0..8 {
        assert_eq!(create(&seed, &std::format!("/f{i}"), NODE_KIND_FILE).0, STATUS_OK);
    }
    let desc = m.desc(0x1_0000_0001);
    m.reads.set(0);
    let opens = FS_OPENS.with(|n| n.get());
    assert_eq!(stat(&desc, "/f0").0, STATUS_OK);
    let first = m.reads.get();
    for i in 0..100 {
        assert_eq!(stat(&desc, &std::format!("/f{}", i % 8)).0, STATUS_OK);
    }
    // A miss is an answer, not a reason to remount.
    assert_eq!(stat(&desc, "/missing").0, STATUS_NOT_FOUND);
    let total = m.reads.get();
    std::println!("duetfs: first stat {first} reads, with 100 more stats {total} reads");
    assert!(total < 40, "{total} device reads");
    assert_eq!(FS_OPENS.with(|n| n.get()) - opens, 1);
}

/// 900 random operations on one medium. Per step: the statuses and the CRC of
/// every block of the medium, so two runs can be compared step by step.
fn random_mix(m: &Medium, cache_id: u64) -> Vec<(u32, u32, u32, u32)> {
    let mut rng = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = |bound: u64| {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng % bound
    };
    let d = m.desc(cache_id);
    let mut block_crcs: Vec<u8> = Vec::new();
    let mut out = Vec::new();
    for step in 0..900u32 {
        let path = std::format!("/n{}", next(14));
        let other = std::format!("/n{}", next(14));
        let op = next(9);
        let data = pattern(next(40_000) as usize, step as u8);
        let offset = next(60_000) as u32;
        let (pst, lr) = stat(&d, &path);
        let node = lr.node_id;
        let (a, b) = (cstr(&path), cstr(&other));
        let st = match op {
            0 => create(&d, &path, NODE_KIND_FILE).0,
            1 => create(&d, &path, NODE_KIND_DIR).0,
            2 | 3 if pst == STATUS_OK => write(&d, node, offset.min(lr.size_bytes), &data),
            4 if pst == STATUS_OK => unsafe { duetfs_truncate(&d, node, offset) },
            5 => unsafe { duetfs_unlink_path(&d, a.as_ptr(), a.len()) },
            6 => rename(&d, &path, &other),
            7 => unsafe { duetfs_link(&d, a.as_ptr(), a.len(), b.as_ptr(), b.len()) },
            8 if step % 2 == 0 => unsafe {
                let name = b"user.k";
                duetfs_xattr_set(
                    &d,
                    a.as_ptr(),
                    a.len(),
                    name.as_ptr(),
                    name.len(),
                    data.as_ptr(),
                    100.min(data.len()),
                )
            },
            _ => unsafe { duetfs_set_mode_path(&d, a.as_ptr(), a.len(), step & 0o777) },
        };
        block_crcs.clear();
        for blk in m.blocks.borrow().iter() {
            block_crcs.extend_from_slice(&crc32(blk).to_le_bytes());
        }
        out.push((pst, node, st, crc32(&block_crcs)));
    }
    out
}

#[test]
fn a_cached_device_writes_exactly_what_an_uncached_one_writes() {
    let _hold = MetaLockGuard::acquire().expect("lock");
    let cached = Medium::formatted(1500); // two CRC-table blocks
    let plain = Medium::from_blocks(cached.blocks.borrow().clone());
    let got = random_mix(&cached, 0x1_0000_0002);
    let want = random_mix(&plain, 0);
    for (step, (g, w)) in got.iter().zip(&want).enumerate() {
        assert_eq!(g, w, "(lookup, node, status, medium) differ at step {step}");
    }
    let ok = got.iter().filter(|r| r.2 == STATUS_OK).count();
    std::println!(
        "duetfs: random mix {ok} of {} ok; device reads {} cached, {} uncached",
        got.len(),
        cached.reads.get(),
        plain.reads.get()
    );
    assert!(ok > 200 && ok < got.len() - 50);
    view(&cached.blocks.borrow());
}

#[test]
fn a_new_identity_format_fsck_and_restore_drop_the_state() {
    let _hold = MetaLockGuard::acquire().expect("lock");
    let m = Medium::formatted(128);
    let a = m.desc(0x1_0000_0003);
    assert_eq!(create(&a, "/old", NODE_KIND_FILE).0, STATUS_OK);
    assert_eq!(stat(&a, "/old").0, STATUS_OK);

    // The handle now names another medium: same handle, next generation.
    let replacement = Medium::formatted(128);
    assert_eq!(create(&replacement.desc(0), "/new", NODE_KIND_FILE).0, STATUS_OK);
    assert_eq!(stat(&a, "/old").0, STATUS_OK);
    *m.blocks.borrow_mut() = replacement.blocks.borrow().clone();
    let b = m.desc(0x2_0000_0003);
    assert_eq!(stat(&b, "/old").0, STATUS_NOT_FOUND);
    assert_eq!(stat(&b, "/new").0, STATUS_OK);

    // Snapshot restore: the file deleted after the snapshot is back.
    assert_eq!(unsafe { duetfs_snapshot_create(&b, 1) }, STATUS_OK);
    let p = cstr("/new");
    assert_eq!(unsafe { duetfs_unlink_path(&b, p.as_ptr(), p.len()) }, STATUS_OK);
    assert_eq!(stat(&b, "/new").0, STATUS_NOT_FOUND);
    assert_eq!(unsafe { duetfs_snapshot_restore(&b) }, STATUS_OK);
    assert_eq!(stat(&b, "/new").0, STATUS_OK);

    // fsck looks at the medium, not at memory: it sees a block that rotted
    // after the volume was mounted.
    let (_, id) = create(&b, "/data", NODE_KIND_FILE);
    assert_eq!(write(&b, id, 0, &pattern(5000, 9)), STATUS_OK);
    assert_eq!(stat(&b, "/data").0, STATUS_OK);
    let target = {
        let blocks = m.blocks.borrow();
        let want = pattern(5000, 9);
        blocks
            .iter()
            .position(|blk| blk[..] == want[..BLOCK_SIZE])
            .expect("data block")
    };
    m.blocks.borrow_mut()[target][7] ^= 0xFF;
    let mut rep = DuetFsFsckReport::default();
    assert_eq!(unsafe { duetfs_fsck(&b, 0, &mut rep) }, STATUS_OK);
    assert_eq!(rep.block_crc_mismatch, 1);

    assert_eq!(stat(&b, "/new").0, STATUS_OK);
    assert_eq!(unsafe { duetfs_mkfs(&b) }, STATUS_OK);
    assert_eq!(stat(&b, "/new").0, STATUS_NOT_FOUND);
}

#[test]
fn a_failed_transaction_drops_the_state_at_every_failure_point() {
    let _hold = MetaLockGuard::acquire().expect("lock");
    let base = {
        let m = Medium::formatted(256);
        let d = m.desc(0);
        let (_, id) = create(&d, "/keep", NODE_KIND_FILE);
        assert_eq!(write(&d, id, 0, &pattern(9000, 1)), STATUS_OK);
        assert_eq!(create(&d, "/from", NODE_KIND_FILE).0, STATUS_OK);
        let blocks = m.blocks.borrow().clone();
        blocks
    };
    type Op = fn(&DuetFsDevice, u32) -> u32;
    let ops: [(&str, Op); 4] = [
        ("create", |d, _| create(d, "/made", NODE_KIND_FILE).0),
        ("overwrite", |d, keep| write(d, keep, 100, &pattern(12000, 2))),
        ("rename", |d, _| rename(d, "/from", "/to")),
        ("unlink", |d, _| {
            let p = cstr("/keep");
            unsafe { duetfs_unlink_path(d, p.as_ptr(), p.len()) }
        }),
    ];
    for (serial, (what, op)) in ops.into_iter().enumerate() {
        let mut points = 0u64;
        for budget in 0.. {
            let m = Medium::from_blocks(base.clone());
            let d = m.desc(0x1_0000_0100 + serial as u64 + (budget << 40));
            let (_, keep) = stat(&d, "/keep");
            m.budget.set(Some(budget));
            let st = op(&d, keep.node_id);
            let exhausted = m.budget.get() == Some(0);
            m.budget.set(None);
            // Whatever the failure left on the medium, the next calls must see
            // exactly what a fresh mount of that medium sees.
            let names = view(&m.blocks.borrow());
            for name in ["keep", "from", "to", "made"] {
                let (lst, lr) = stat(&d, &std::format!("/{name}"));
                let want = names.iter().find(|(n, _)| n == name);
                assert_eq!(lst == STATUS_OK, want.is_some(), "{what}, budget {budget}: /{name}");
                if let Some((_, data)) = want {
                    assert_eq!(lr.size_bytes as usize, data.len(), "{what}, budget {budget}: /{name}");
                }
            }
            // And a later write commits on top of the medium's real state.
            assert_eq!(
                create(&d, "/after", NODE_KIND_FILE).0,
                STATUS_OK,
                "{what}, budget {budget}"
            );
            assert!(view(&m.blocks.borrow()).iter().any(|(n, _)| n == "after"));
            points += 1;
            if st == STATUS_OK && !exhausted {
                break;
            }
        }
        assert!(points > 6, "{what}: only {points} failure points");
    }
}

#[test]
fn a_block_damaged_once_on_its_way_in_does_not_stay_damaged() {
    let _hold = MetaLockGuard::acquire().expect("lock");
    let m = Medium::formatted(128);
    let d = m.desc(0x1_0000_0011);
    let (_, dir) = create(&d, "/dir", NODE_KIND_DIR);
    assert_ne!(dir, 0);
    assert_eq!(create(&d, "/dir/f", NODE_KIND_FILE).0, STATUS_OK);
    let mut damaged = 0;
    let mut refused = 0;
    for lba in 0..128 {
        // The first call of a mount reads every block a lookup needs.
        assert_eq!(duetfs_forget_mounts(), STATUS_OK);
        m.flip_once.set(Some(lba));
        let first = stat(&d, "/dir/f").0;
        if m.flip_once.take().is_some() {
            assert_eq!(first, STATUS_OK, "block {lba} was not read");
            continue;
        }
        damaged += 1;
        refused += u32::from(first != STATUS_OK);
        // The medium is fine, so the next lookup and the next change work.
        assert_eq!(stat(&d, "/dir/f").0, STATUS_OK, "lookup after block {lba}");
        assert_eq!(
            create(&d, &std::format!("/dir/n{lba}"), NODE_KIND_FILE).0,
            STATUS_OK,
            "create after block {lba}"
        );
    }
    std::println!("duetfs: {damaged} blocks damaged once, {refused} lookups refused");
    // Superblock, bitmap, CRC table, node table and two directory blocks.
    assert!(damaged >= 6 && refused >= 5, "{damaged} damaged, {refused} refused");
    view(&m.blocks.borrow());
}

#[test]
fn a_call_inside_another_leaves_no_state() {
    let _hold = MetaLockGuard::acquire().expect("lock");
    const ID: u64 = 0x1_0000_0012;
    let m = Medium::formatted(128);
    let d = m.desc(ID);
    let (_, id) = create(&d, "/data", NODE_KIND_FILE);
    let data = pattern(3 * BLOCK_SIZE, 5);
    assert_eq!(write(&d, id, 0, &data), STATUS_OK);
    assert_eq!(stat(&d, "/data").0, STATUS_OK);

    // The read runs on kept state; while its data is on the way, the same task
    // creates a file. The state the read started from is now out of date.
    m.in_read_many.set(Some(|m| {
        assert_eq!(create(&m.desc(ID), "/inner", NODE_KIND_FILE).0, STATUS_OK);
    }));
    let mut got = alloc::vec![0u8; data.len()];
    let mut n = 0usize;
    let st = unsafe { duetfs_read_file(&d, id, 0, got.as_mut_ptr().cast(), got.len(), &mut n) };
    assert_eq!((st, n), (STATUS_OK, data.len()));
    assert_eq!(got, data);
    assert!(m.in_read_many.take().is_none(), "the read did not reach the device");

    let opens = FS_OPENS.with(|n| n.get());
    assert_eq!(stat(&d, "/inner").0, STATUS_OK);
    assert_eq!(
        FS_OPENS.with(|n| n.get()) - opens,
        1,
        "the next call mounts from the device"
    );
    assert_eq!(create(&d, "/after", NODE_KIND_FILE).0, STATUS_OK);
    let names: Vec<String> = view(&m.blocks.borrow()).into_iter().map(|(n, _)| n).collect();
    assert_eq!(names, ["after", "data", "inner"]);
}

#[test]
fn a_change_refused_after_its_first_commit_is_followed_by_a_full_mount() {
    let _hold = MetaLockGuard::acquire().expect("lock");
    let m = Medium::formatted(128);
    let d = m.desc(0x1_0000_0009);
    // Fill the root directory's block, then all free space but one block.
    for i in 0..DIRENT_SLOTS_PER_BLOCK {
        assert_eq!(create(&d, &std::format!("/f{i}"), NODE_KIND_FILE).0, STATUS_OK);
    }
    let (_, lr) = stat(&d, "/f0");
    let mut size = 0u32;
    while write(&d, lr.node_id, size, &[1; BLOCK_SIZE]) == STATUS_OK {
        size += BLOCK_SIZE as u32;
    }
    assert!(size > 0);
    let one_less = size - BLOCK_SIZE as u32;
    assert_eq!(unsafe { duetfs_truncate(&d, lr.node_id, one_less) }, STATUS_OK);

    // A kept state answers without a mount.
    assert_eq!(stat(&d, "/f1").0, STATUS_OK);
    let opens = FS_OPENS.with(|n| n.get());
    assert_eq!(stat(&d, "/f1").0, STATUS_OK);
    assert_eq!(FS_OPENS.with(|n| n.get()), opens);

    // The new file takes the last block and its node is committed; then its
    // name needs a second directory block and is refused. No device call fails.
    let writes = m.writes.get();
    assert_eq!(create(&d, "/one-more", NODE_KIND_FILE).0, STATUS_NO_SPACE_DATA);
    assert!(m.writes.get() > writes, "refused before it wrote anything");
    assert_eq!(FS_OPENS.with(|n| n.get()), opens);
    assert_eq!(stat(&d, "/one-more").0, STATUS_NOT_FOUND);
    assert_eq!(FS_OPENS.with(|n| n.get()), opens + 1);
}

#[test]
fn a_volume_replaced_behind_the_cache_is_not_written() {
    let _hold = MetaLockGuard::acquire().expect("lock");
    let m = Medium::formatted(128);
    let d = m.desc(0x1_0000_0005);
    let (_, id) = create(&d, "/f", NODE_KIND_FILE);
    assert_eq!(stat(&d, "/f").0, STATUS_OK);
    // Something else formatted the device without going through DuetFS.
    m.blocks.borrow_mut()[SUPERBLOCK_LBA as usize] = [0xEB; BLOCK_SIZE];
    let before = m.blocks.borrow().clone();
    assert_ne!(write(&d, id, 0, b"clobber"), STATUS_OK);
    assert_ne!(create(&d, "/g", NODE_KIND_FILE).0, STATUS_OK);
    assert!(*m.blocks.borrow() == before, "wrote to a volume that is gone");
    assert_ne!(stat(&d, "/f").0, STATUS_OK);
}

#[test]
fn another_formatter_can_make_duetfs_forget_the_erased_volume() {
    let _hold = MetaLockGuard::acquire().expect("lock");
    let m = Medium::formatted(128);
    let d = m.desc(0x1_0000_000A);
    assert_eq!(create(&d, "/old", NODE_KIND_FILE).0, STATUS_OK);
    assert_eq!(stat(&d, "/old").0, STATUS_OK);
    m.blocks.borrow_mut()[SUPERBLOCK_LBA as usize] = [0xEB; BLOCK_SIZE];
    // The documented limit: nothing told DuetFS yet.
    assert_eq!(stat(&d, "/old").0, STATUS_OK);
    assert_eq!(duetfs_forget_mounts(), STATUS_OK);
    assert_ne!(stat(&d, "/old").0, STATUS_OK);

    // Without the metadata lock it must not claim to have forgotten.
    set_refuse_for_test(true);
    let refused = duetfs_forget_mounts();
    set_refuse_for_test(false);
    assert_ne!(refused, STATUS_OK);
}

#[test]
fn a_read_only_device_keeps_its_journal_overlay() {
    let _hold = MetaLockGuard::acquire().expect("lock");
    let mut dev = VecBlockDev::new(128);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let (id, layout, lba) = {
        let mut fs = Fs::open(&mut dev).expect("open");
        let id = fs.create_file(ROOT_NODE_ID, b"f").expect("create");
        fs.write_at(id, 0, &[0x11; BLOCK_SIZE]).expect("write");
        for i in 0..40u8 {
            let other = fs
                .create_file(ROOT_NODE_ID, std::format!("o{i}").as_bytes())
                .expect("create");
            fs.write_at(other, 0, &[i; 64]).expect("write");
        }
        (id, fs.layout, fs.read_node(id).expect("node").extents[0].block)
    };
    // A committed, unapplied txn that rewrites the node block with itself and
    // the data block's CRC untouched: the overlay must be live on each call.
    let node_lba = layout.node_table_lba;
    let good = dev.blocks[node_lba as usize];
    journal::inject_committed_for_test(&mut dev, &layout, 1, &[(node_lba, &good)]).expect("inject");
    dev.blocks[node_lba as usize] = [0; BLOCK_SIZE]; // torn apply
    let m = Medium::from_blocks(dev.blocks);
    let d = DuetFsDevice {
        read_only: 1,
        ..m.desc(0x1_0000_0006)
    };
    for _ in 0..3 {
        let (st, lr) = stat(&d, "/f");
        assert_eq!((st, lr.node_id, lr.size_bytes), (STATUS_OK, id, BLOCK_SIZE as u32));
        let mut buf = [0u8; BLOCK_SIZE];
        let mut n = 0usize;
        assert_eq!(
            unsafe { duetfs_read_file(&d, id, 0, buf.as_mut_ptr().cast(), buf.len(), &mut n) },
            STATUS_OK
        );
        assert_eq!((n, buf[0]), (BLOCK_SIZE, 0x11));
        // Read enough blocks through other node-table blocks to push the
        // overlaid one out of any block cache.
        for node in 16..40 {
            assert_eq!(
                unsafe { duetfs_read_file(&d, node, 0, buf.as_mut_ptr().cast(), 64, &mut n) },
                STATUS_OK
            );
            assert_eq!(n, 64);
        }
    }
    assert_eq!(m.writes.get(), 0);
    assert_eq!(m.blocks.borrow()[lba as usize][0], 0x11);

    // Without a pending txn a read-only stat costs nothing once mounted.
    let clean = Medium::formatted(128);
    let d = DuetFsDevice {
        read_only: 1,
        ..clean.desc(0x1_0000_0007)
    };
    assert_eq!(stat(&d, "/").0, STATUS_OK);
    let reads = clean.reads.get();
    for _ in 0..20 {
        assert_eq!(stat(&d, "/").0, STATUS_OK);
    }
    assert_eq!(clean.reads.get(), reads);
}

#[test]
fn every_write_log_prefix_shows_the_old_or_the_new_state() {
    let _hold = MetaLockGuard::acquire().expect("lock");
    let m = Medium::formatted(256);
    let d = m.desc(0x1_0000_0008);
    let (_, id) = create(&d, "/doc", NODE_KIND_FILE);
    assert_eq!(write(&d, id, 0, &pattern(9000, 1)), STATUS_OK);

    let base = m.blocks.borrow().clone();
    *m.log.borrow_mut() = Some(Vec::new());
    // (writes issued so far, state) at each operation boundary.
    let mut states = alloc::vec![(0usize, view(&base))];
    let mark = |states: &mut Vec<(usize, Vec<(String, Vec<u8>)>)>| {
        let n = m.log.borrow().as_ref().map_or(0, |l| l.len());
        states.push((n, view(&m.blocks.borrow())));
    };
    assert_eq!(create(&d, "/fresh", NODE_KIND_FILE).0, STATUS_OK);
    mark(&mut states);
    assert_eq!(rename(&d, "/doc", "/renamed"), STATUS_OK);
    mark(&mut states);
    assert_eq!(write(&d, id, 0, &pattern(9000, 2)), STATUS_OK);
    mark(&mut states);
    let log = m.log.borrow_mut().take().expect("log");
    assert_eq!(states.last().map(|s| s.0), Some(log.len()));

    let mut img = base;
    let (mut old_seen, mut new_seen) = (0u32, 0u32);
    for n in 0..=log.len() {
        if n > 0 {
            let (lba, bytes) = &log[n - 1];
            img[*lba as usize] = *bytes;
        }
        let op = states.iter().rposition(|s| s.0 <= n).expect("op");
        let got = view(&img);
        let old = &states[op].1;
        let new = &states[(op + 1).min(states.len() - 1)].1;
        assert!(
            got == *old || got == *new,
            "cut after write {n} of {}: mixed state",
            log.len()
        );
        if got == *old {
            old_seen += 1;
        } else {
            new_seen += 1;
        }
    }
    std::println!(
        "duetfs: {} power-cut points, {old_seen} old, {new_seen} new",
        log.len() + 1
    );
    assert!(old_seen > 3 && new_seen > 3);
}
