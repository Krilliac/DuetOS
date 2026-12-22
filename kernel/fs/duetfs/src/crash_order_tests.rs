// Crash-point tests for DuetFS multi-commit operations and read-only
// mounts of a volume with a committed-but-unapplied journal txn.
//
// Crash model: the device persists writes in order; a power loss after
// write N keeps writes 0..N and drops the rest. Each test records every
// block write an operation issues, then rebuilds the image at every
// possible crash point and checks the invariant on the recovered volume
// (a read-write `Fs::open` replays the journal first, as at boot).
//
//   - link / unlink / rename (triage B6): at every crash point and on
//     every error path, a named node's link_count EQUALS the dirents
//     naming it (the count rides in the dirent's own journal txn,
//     `NodeFold`), so unlinking one name can never free an inode another
//     name still points at, and no over-count is left for fsck to repair.
//   - create_symlink (triage B39): at every crash point the name is
//     either absent or a symlink holding the full target.
//   - read-only open (triage B7): a bare read-only device with a
//     half-applied committed txn refuses to mount; through `ReplayView`
//     (what the FFI uses) it mounts and reads the committed state.

use alloc::vec;
use alloc::vec::Vec;
use core::cell::Cell;
use core::ffi::c_void;

use crate::block_dev::{BlockDevice, BlockResult};
use crate::ffi::{duetfs_lookup, duetfs_read_file, DuetFsDevice, DuetFsLookupResult};
use crate::format::{BLOCK_SIZE, JOURNAL_STATE_COMMITTED, NODE_KIND_DIR, NODE_KIND_SYMLINK, ROOT_NODE_ID};
use crate::fs::{Fs, FsError};
use crate::journal::ReplayView;
use crate::test_support::VecBlockDev;

/// Pass-through device that records every write (lba + bytes) in order.
struct RecordingDev {
    inner: VecBlockDev,
    log: Vec<(u32, [u8; BLOCK_SIZE])>,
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
        self.log.push((lba, copy));
        Ok(())
    }
}

/// Run `op` on a copy of `base` and return the writes it issued.
fn record<F>(base: &VecBlockDev, op: F) -> Vec<(u32, [u8; BLOCK_SIZE])>
where
    F: FnOnce(&mut Fs<'_, RecordingDev>),
{
    let mut rec = RecordingDev {
        inner: clone_dev(base),
        log: Vec::new(),
    };
    {
        let mut fs = Fs::open(&mut rec).expect("open recording fs");
        op(&mut fs);
    }
    rec.log
}

fn clone_dev(base: &VecBlockDev) -> VecBlockDev {
    VecBlockDev {
        blocks: base.blocks.clone(),
        read_only: base.read_only,
    }
}

/// `base` with the first `n` recorded writes applied (power loss after write n).
fn crash_image(base: &VecBlockDev, log: &[(u32, [u8; BLOCK_SIZE])], n: usize) -> VecBlockDev {
    let mut img = clone_dev(base);
    for (lba, bytes) in &log[..n] {
        img.blocks[*lba as usize] = *bytes;
    }
    img
}

/// Dirents naming each node id, summed over every directory.
fn names_per_node<D: BlockDevice + ?Sized>(fs: &Fs<'_, D>, what: &str) -> Vec<u32> {
    let mut names = vec![0u32; fs.sb.node_count as usize];
    for id in 0..fs.sb.node_count {
        let node = fs.read_node_raw(id).expect("read node");
        if node.kind != NODE_KIND_DIR {
            continue;
        }
        if let Err(e) = fs.readdir(id, 0, usize::MAX, |e| names[e.node_id as usize] += 1) {
            panic!("{what}: readdir of node {id} failed: {e:?}");
        }
    }
    names
}

/// Dirent counts per node on `base` (the state before an operation).
fn names_before(base: &VecBlockDev) -> Vec<u32> {
    let mut img = clone_dev(base);
    let fs = Fs::open(&mut img).expect("open base");
    names_per_node(&fs, "base")
}

/// The B6 invariant: every named node's link_count equals the dirents
/// naming it (fsck `link_count_mismatch` stays 0 over the named nodes),
/// every node that had a name before the operation (per `before`) still has
/// one unless it is listed in `may_lose` (the inode a rename or unlink
/// drops), and no node owns a block the bitmap calls free or shares a block
/// with another node (fsck `missing_blocks` / `bad_extents`). Only an
/// unnamed node (the inode an interrupted free leaves) or a block nobody
/// owns may leak.
fn assert_link_counts_cover_names(img: &mut VecBlockDev, what: &str, n: usize, before: &[u32], may_lose: &[u32]) {
    let mut fs = Fs::open(img).expect("reopen after crash");
    let ctx = alloc::format!("{what}: crash after write {n}");
    let names = names_per_node(&fs, &ctx);
    for (id, &named) in names.iter().enumerate() {
        if id as u32 == ROOT_NODE_ID {
            continue;
        }
        let had_name = before.get(id).is_some_and(|&b| b > 0);
        assert!(
            named > 0 || !had_name || may_lose.contains(&(id as u32)),
            "{what}: crash after write {n}: node {id} lost every name"
        );
        if named == 0 {
            continue;
        }
        let node = fs.read_node_raw(id as u32).expect("read node");
        assert_eq!(
            named, node.link_count,
            "{what}: crash after write {n}: node {id} has {named} names but link_count {}",
            node.link_count
        );
    }
    let report = fs.fsck(false).expect("fsck check");
    assert_eq!(
        (report.missing_blocks, report.bad_extents),
        (0, 0),
        "{what}: crash after write {n}: a node owns a free or shared block"
    );
    // Any over-count the crash left on a named node is repairable. (A node
    // left with no name at all is an orphan: fsck reports it, repair does
    // not recycle it yet.)
    fs.fsck(true).expect("fsck repair");
    let names = names_per_node(&fs, &ctx);
    for (id, &named) in names.iter().enumerate() {
        if id as u32 == ROOT_NODE_ID || named == 0 {
            continue;
        }
        let node = fs.read_node_raw(id as u32).expect("read node");
        assert_eq!(
            named, node.link_count,
            "{what}: crash after write {n}: fsck repair left node {id}'s link_count wrong"
        );
    }
}

fn check_every_crash_point<F>(base: &VecBlockDev, what: &str, may_lose: &[u32], op: F)
where
    F: FnOnce(&mut Fs<'_, RecordingDev>),
{
    let before = names_before(base);
    let log = record(base, op);
    assert!(log.len() > 2, "{what}: operation issued too few writes to test");
    for n in 0..=log.len() {
        let mut img = crash_image(base, &log, n);
        assert_link_counts_cover_names(&mut img, what, n, &before, may_lose);
    }
}

#[test]
fn b6_link_keeps_link_count_covering_names_at_every_crash_point() {
    let mut base = VecBlockDev::new(128);
    crate::mkfs::format(&mut base).expect("mkfs");
    let (a_id, sub_id) = {
        let mut fs = Fs::open(&mut base).expect("open");
        let sub_id = fs.create_dir(ROOT_NODE_ID, b"sub").expect("mkdir");
        let a_id = fs.create_file(ROOT_NODE_ID, b"a").expect("create");
        fs.write_at(a_id, 0, b"payload").expect("write");
        (a_id, sub_id)
    };
    check_every_crash_point(&base, "link /a -> /sub/b", &[], |fs| {
        fs.link(a_id, sub_id, b"b").expect("link");
    });
}

#[test]
fn b6_cross_dir_rename_keeps_link_count_covering_names_at_every_crash_point() {
    let mut base = VecBlockDev::new(128);
    crate::mkfs::format(&mut base).expect("mkfs");
    let (d1, d2, old) = {
        let mut fs = Fs::open(&mut base).expect("open");
        let d1 = fs.create_dir(ROOT_NODE_ID, b"d1").expect("mkdir d1");
        let d2 = fs.create_dir(ROOT_NODE_ID, b"d2").expect("mkdir d2");
        let f = fs.create_file(d1, b"f").expect("create f");
        fs.write_at(f, 0, b"moving").expect("write f");
        fs.create_dir(d1, b"sd").expect("mkdir sd");
        let g = fs.create_file(d1, b"g").expect("create g");
        fs.write_at(g, 0, b"replacing").expect("write g");
        let old = fs.create_file(d2, b"old").expect("create old");
        fs.write_at(old, 0, b"replaced").expect("write old");
        (d1, d2, old)
    };
    check_every_crash_point(&base, "rename /d1/f -> /d2/f", &[], |fs| {
        fs.rename(d1, b"f", d2, b"f").expect("rename file");
    });
    check_every_crash_point(&base, "rename /d1/sd -> /d2/sd", &[], |fs| {
        fs.rename(d1, b"sd", d2, b"sd").expect("rename dir");
    });
    check_every_crash_point(&base, "rename /d1/g -> /d2/old (replace)", &[old], |fs| {
        fs.rename(d1, b"g", d2, b"old").expect("rename replace");
    });
}

/// `/d1/f` (also linked as `/d1/f2` and `/d2/f3`), `/d1/g`, `/d2/old` (also
/// linked as `/d1/old2`): fixtures where the inode losing a name keeps
/// another one, so its lowered count rides in the directory commit.
fn multiply_linked_base() -> (VecBlockDev, u32, u32, u32, u32) {
    let mut base = VecBlockDev::new(128);
    crate::mkfs::format(&mut base).expect("mkfs");
    let ids = {
        let mut fs = Fs::open(&mut base).expect("open");
        let d1 = fs.create_dir(ROOT_NODE_ID, b"d1").expect("mkdir d1");
        let d2 = fs.create_dir(ROOT_NODE_ID, b"d2").expect("mkdir d2");
        let f = fs.create_file(d1, b"f").expect("create f");
        fs.write_at(f, 0, b"linked").expect("write f");
        fs.link(f, d1, b"f2").expect("link f2");
        fs.link(f, d2, b"f3").expect("link f3");
        let g = fs.create_file(d1, b"g").expect("create g");
        fs.write_at(g, 0, b"replacing").expect("write g");
        let old = fs.create_file(d2, b"old").expect("create old");
        fs.write_at(old, 0, b"replaced").expect("write old");
        fs.link(old, d1, b"old2").expect("link old2");
        (d1, d2, f, old)
    };
    (base, ids.0, ids.1, ids.2, ids.3)
}

#[test]
fn b6_unlink_and_replacing_renames_keep_link_count_exact_at_every_crash_point() {
    let (base, d1, d2, f, old) = multiply_linked_base();
    // Same-dir and cross-dir names of a node with three links.
    check_every_crash_point(&base, "unlink /d1/f2 (same-dir sibling stays)", &[], |fs| {
        fs.unlink(d1, b"f2").expect("unlink f2");
    });
    check_every_crash_point(&base, "unlink /d2/f3 (parent moves off d2)", &[], |fs| {
        fs.unlink(d2, b"f3").expect("unlink f3");
    });
    // The replaced inode keeps a name in the other directory: two nodes
    // ride in the new-name txn.
    check_every_crash_point(&base, "rename /d1/g -> /d2/old (old keeps /d1/old2)", &[], |fs| {
        fs.rename(d1, b"g", d2, b"old").expect("rename replace");
    });
    check_every_crash_point(&base, "rename /d1/g -> /d1/old2 (old keeps /d2/old)", &[], |fs| {
        fs.rename(d1, b"g", d1, b"old2").expect("same-dir replace");
    });
    // The moved inode itself has other names.
    check_every_crash_point(&base, "rename /d1/f -> /d2/fm (f keeps two names)", &[], |fs| {
        fs.rename(d1, b"f", d2, b"fm").expect("rename linked");
    });
    let _ = (f, old);
}

#[test]
fn b6_unlink_and_replacing_renames_keep_link_count_exact_on_error_paths() {
    let (base, d1, d2, _f, _old) = multiply_linked_base();
    check_every_fault_window(&base, "unlink /d2/f3", &[], |fs| {
        let _ = fs.unlink(d2, b"f3");
    });
    check_every_fault_window(&base, "rename /d1/g -> /d2/old (old keeps /d1/old2)", &[], |fs| {
        let _ = fs.rename(d1, b"g", d2, b"old");
    });
}

/// Directory updates that take the CoW path (a full block, so the add
/// grows the directory) still carry the node in their final txn.
#[test]
fn b6_link_into_a_growing_directory_keeps_link_count_exact_at_every_crash_point() {
    let mut base = VecBlockDev::new(128);
    crate::mkfs::format(&mut base).expect("mkfs");
    let (f, dir) = {
        let mut fs = Fs::open(&mut base).expect("open");
        let dir = fs.create_dir(ROOT_NODE_ID, b"full").expect("mkdir");
        let f = fs.create_file(ROOT_NODE_ID, b"f").expect("create");
        for i in 0..crate::format::DIRENT_SLOTS_PER_BLOCK {
            let name = alloc::format!("e{i:02}");
            fs.link(f, dir, name.as_bytes()).expect("fill block 0");
        }
        (f, dir)
    };
    check_every_crash_point(&base, "link /f -> /full/grow (CoW grow)", &[], |fs| {
        fs.link(f, dir, b"grow").expect("link grow");
    });
    check_every_crash_point(&base, "unlink /full/e00 (tail swap)", &[], |fs| {
        fs.unlink(dir, b"e00").expect("unlink e00");
    });
}

#[test]
fn b39_symlink_is_absent_or_complete_at_every_crash_point() {
    const TARGET: &[u8] = b"/d1/some/target/path";
    let mut base = VecBlockDev::new(128);
    crate::mkfs::format(&mut base).expect("mkfs");
    let log = record(&base, |fs| {
        fs.create_symlink(ROOT_NODE_ID, b"l", TARGET).expect("symlink");
    });
    assert!(log.len() > 2);
    for n in 0..=log.len() {
        let mut img = crash_image(&base, &log, n);
        let fs = Fs::open(&mut img).expect("reopen after crash");
        match fs.lookup_path(b"/l") {
            Err(FsError::NotFound) => {}
            Ok(r) => {
                assert_eq!(
                    r.node.kind, NODE_KIND_SYMLINK,
                    "crash after write {n}: /l is not a symlink"
                );
                let mut buf = [0u8; 64];
                let got = fs.readlink(r.node_id, &mut buf).expect("readlink");
                assert_eq!(
                    &buf[..got as usize],
                    TARGET,
                    "crash after write {n}: /l published with a partial target"
                );
            }
            Err(e) => panic!("crash after write {n}: lookup failed with {e:?}"),
        }
    }
}

/// Image whose last txn (a CoW rewrite of /a) is committed, with only the
/// first `applied` of its target writes reaching the device.
fn committed_unapplied_image(applied: usize) -> (VecBlockDev, u32) {
    let mut base = VecBlockDev::new(128);
    crate::mkfs::format(&mut base).expect("mkfs");
    let a_id = {
        let mut fs = Fs::open(&mut base).expect("open");
        let a_id = fs.create_file(ROOT_NODE_ID, b"a").expect("create");
        fs.write_at(a_id, 0, b"old-content").expect("write old");
        a_id
    };
    let journal_lba = {
        let fs = Fs::open(&mut base).expect("open");
        fs.layout.journal_lba
    };
    let log = record(&base, |fs| {
        fs.write_at(a_id, 0, b"new-content").expect("write new");
    });
    let commit = log
        .iter()
        .rposition(|(lba, b)| {
            *lba == journal_lba && u32::from_le_bytes([b[4], b[5], b[6], b[7]]) == JOURNAL_STATE_COMMITTED
        })
        .expect("a committed descriptor write");
    // Writes after the commit up to the clearing descriptor write are the apply.
    let clear = commit
        + 1
        + log[commit + 1..]
            .iter()
            .position(|(lba, _)| *lba == journal_lba)
            .expect("a clearing descriptor write");
    let targets = clear - commit - 1;
    assert!(targets >= 2, "txn too small to split");
    assert!(applied <= targets);
    let mut img = crash_image(&base, &log, commit + 1 + applied);
    img.read_only = true;
    (img, a_id)
}

#[test]
fn b7_bare_read_only_open_refuses_a_half_applied_txn() {
    let (mut img, _) = committed_unapplied_image(1);
    assert!(
        matches!(Fs::open(&mut img), Err(FsError::Corrupt)),
        "read-only open mounted a volume with a half-applied committed txn"
    );
}

#[test]
fn b7_read_only_open_mounts_when_the_txn_is_fully_applied_but_not_cleared() {
    let (img, a_id) = committed_unapplied_image(0);
    // Build the fully applied image by copying every block the replay view
    // presents (targets replaced, descriptor still COMMITTED) into a copy.
    let mut rw = clone_dev(&img);
    rw.read_only = false;
    let overlay = ReplayView::new(clone_dev(&img));
    assert!(overlay.overlaid_blocks() >= 2);
    let mut buf = [0u8; BLOCK_SIZE];
    for lba in 0..rw.block_count() {
        assert!(overlay.read_block(lba, &mut buf).is_ok(), "read lba {lba}");
        rw.blocks[lba as usize] = buf;
    }
    rw.read_only = true;
    let fs = Fs::open(&mut rw).expect("applied-but-not-cleared txn must mount read-only");
    let mut out = [0u8; 16];
    let got = fs.read_at(a_id, 0, &mut out).expect("read");
    assert_eq!(&out[..got as usize], b"new-content");
}

#[test]
fn b7_replay_view_presents_the_committed_state_read_only() {
    for applied in 0..2 {
        let (img, a_id) = committed_unapplied_image(applied);
        let mut view = ReplayView::new(img);
        assert!(view.overlaid_blocks() >= 2);
        {
            let mut fs = Fs::open(&mut view).expect("read-only open through the replay view");
            let mut out = [0u8; 16];
            let got = fs.read_at(a_id, 0, &mut out).expect("read");
            assert_eq!(&out[..got as usize], b"new-content", "applied={applied}");
            let report = fs.fsck(false).expect("fsck");
            assert_eq!(report.block_crc_mismatch, 0, "applied={applied}");
            assert_eq!(report.leaked_blocks + report.missing_blocks, 0, "applied={applied}");
            assert_eq!(report.link_count_mismatch, 0, "applied={applied}");
        }
    }
}

unsafe extern "C" fn ro_read_cb(cookie: *mut c_void, lba: u32, dst: *mut u8) -> i32 {
    let dev = unsafe { &*(cookie as *const VecBlockDev) };
    let slice = unsafe { core::slice::from_raw_parts_mut(dst, BLOCK_SIZE) };
    if dev.read_block(lba, slice).is_ok() {
        0
    } else {
        -1
    }
}

unsafe extern "C" fn ro_write_cb(_cookie: *mut c_void, _lba: u32, _src: *const u8) -> i32 {
    -1
}

#[test]
fn b7_ffi_read_only_device_reads_the_committed_state() {
    let (mut img, _) = committed_unapplied_image(0);
    let snapshot = img.blocks.clone();
    let desc = DuetFsDevice {
        cookie: (&mut img as *mut VecBlockDev).cast::<c_void>(),
        block_count: 128,
        read_only: 1,
        read: Some(ro_read_cb),
        write: Some(ro_write_cb),
        flush: Some(crate::test_support::noop_flush),
        ..DuetFsDevice::NONE
    };
    let path = c"/a".to_bytes_with_nul();
    let mut lr = DuetFsLookupResult {
        kind: 0,
        node_id: 0,
        size_bytes: 0,
        child_count: 0,
        mode: 0,
    };
    assert_eq!(unsafe { duetfs_lookup(&desc, path.as_ptr(), path.len(), &mut lr) }, 0);
    let mut out = [0u8; 16];
    let mut got = 0usize;
    assert_eq!(
        unsafe { duetfs_read_file(&desc, lr.node_id, 0, out.as_mut_ptr().cast(), out.len(), &mut got) },
        0
    );
    assert_eq!(
        &out[..got],
        b"new-content",
        "read-only FFI read lost the committed write"
    );
    assert!(img.blocks == snapshot, "read-only FFI call modified the device");
}

/// Transient faults. Writes numbered `fail_from..fail_from + fail_len`
/// (0-based, counted from mount) report an error. With `lands` the failing
/// write still reaches the medium (it completed, the error came after);
/// without, it is dropped. The first failing write also arms the read
/// faults: counted from that point, reads numbered `read_skip..read_skip +
/// read_len` report an error too (`read_len == 0`: no read faults). Every
/// other access goes through, so an operation's error path (re-read,
/// undo, restore) runs against a device that works again.
struct FaultDev {
    inner: VecBlockDev,
    writes: usize,
    fail_from: usize,
    fail_len: usize,
    lands: bool,
    read_skip: usize,
    read_len: usize,
    /// Reads since the first failing write; `None` until it happens.
    reads_after_fault: Cell<Option<usize>>,
}

impl FaultDev {
    fn new(base: &VecBlockDev, fail_from: usize, fail_len: usize, lands: bool) -> Self {
        Self {
            inner: clone_dev(base),
            writes: 0,
            fail_from,
            fail_len,
            lands,
            read_skip: 0,
            read_len: 0,
            reads_after_fault: Cell::new(None),
        }
    }
}

impl BlockDevice for FaultDev {
    fn block_count(&self) -> u32 {
        self.inner.block_count()
    }

    fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }

    fn read_block(&self, lba: u32, dst: &mut [u8]) -> BlockResult<()> {
        if let Some(k) = self.reads_after_fault.get() {
            self.reads_after_fault.set(Some(k + 1));
            if k >= self.read_skip && k - self.read_skip < self.read_len {
                return Err(crate::block_dev::BlockError::Io);
            }
        }
        self.inner.read_block(lba, dst)
    }

    fn write_block(&mut self, lba: u32, src: &[u8]) -> BlockResult<()> {
        let n = self.writes;
        self.writes += 1;
        let fails = n >= self.fail_from && n - self.fail_from < self.fail_len;
        if !fails {
            return self.inner.write_block(lba, src);
        }
        if self.reads_after_fault.get().is_none() {
            self.reads_after_fault.set(Some(0));
        }
        if self.lands {
            self.inner.write_block(lba, src)?;
        }
        Err(crate::block_dev::BlockError::Io)
    }
}

/// Run `op` on `dev` (a fresh `FaultDev`), ignoring its result, then
/// remount the medium without faults and check the B6 invariant.
fn run_fault_case<F>(mut dev: FaultDev, tag: &str, before: &[u32], may_lose: &[u32], op: &F)
where
    F: Fn(&mut Fs<'_, FaultDev>),
{
    if let Ok(mut fs) = Fs::open(&mut dev) {
        op(&mut fs);
    }
    assert_link_counts_cover_names(&mut dev.inner, tag, dev.fail_from, before, may_lose);
}

/// Reads to skip after the first failed write before the read faults
/// start. An error path's recovery (replay, reloads, the settled re-read)
/// issues well under this many reads in these small fixtures.
const READ_FAULT_SKIP_MAX: usize = 24;

/// Run `op` against every transient fault window, ignoring its result,
/// then remount and check the B6 invariant. Two sweeps:
///   - write faults only: every start write, lengths 1..=16, dropped and
///     landed. Drives a failed dirent update, a failed undo, and a restore
///     write that succeeds again afterwards.
///   - one failed write plus read faults armed by it: one failed read, or
///     every read from then on, after skipping 0..=READ_FAULT_SKIP_MAX
///     reads. Drives a failed re-read on an error path (the commit path's
///     replay succeeds, then the read that checks what a name now names
///     fails, so only a known answer may justify an undo) and a failed
///     reload of the in-memory bitmap / CRC table after a failed commit.
fn check_every_fault_window<F>(base: &VecBlockDev, what: &str, may_lose: &[u32], op: F)
where
    F: Fn(&mut Fs<'_, FaultDev>),
{
    let before = names_before(base);
    let writes = {
        let mut dev = FaultDev::new(base, usize::MAX, 0, false);
        {
            let mut fs = Fs::open(&mut dev).expect("open fault fs");
            op(&mut fs);
        }
        dev.writes
    };
    assert!(writes > 2, "{what}: operation issued too few writes to test");
    for lands in [false, true] {
        for fail_from in 0..writes {
            for fail_len in 1..=16 {
                let tag = alloc::format!("{what} (faults {fail_from}+{fail_len}, lands={lands})");
                let dev = FaultDev::new(base, fail_from, fail_len, lands);
                run_fault_case(dev, &tag, &before, may_lose, &op);
            }
        }
    }
    for lands in [false, true] {
        for fail_from in 0..writes {
            for read_skip in 0..=READ_FAULT_SKIP_MAX {
                for read_len in [1, usize::MAX] {
                    let tag =
                        alloc::format!("{what} (faults {fail_from}+1, lands={lands}, reads {read_skip}+{read_len})");
                    let mut dev = FaultDev::new(base, fail_from, 1, lands);
                    dev.read_skip = read_skip;
                    dev.read_len = read_len;
                    run_fault_case(dev, &tag, &before, may_lose, &op);
                }
            }
        }
    }
}

#[test]
fn b6_link_error_paths_keep_link_count_covering_names() {
    let mut base = VecBlockDev::new(128);
    crate::mkfs::format(&mut base).expect("mkfs");
    let (a_id, sub_id) = {
        let mut fs = Fs::open(&mut base).expect("open");
        let sub_id = fs.create_dir(ROOT_NODE_ID, b"sub").expect("mkdir");
        let a_id = fs.create_file(ROOT_NODE_ID, b"a").expect("create");
        fs.write_at(a_id, 0, b"payload").expect("write");
        (a_id, sub_id)
    };
    check_every_fault_window(&base, "link /a -> /sub/b", &[], |fs| {
        let _ = fs.link(a_id, sub_id, b"b");
    });
}

#[test]
fn b6_cross_dir_rename_error_paths_keep_link_count_covering_names() {
    let mut base = VecBlockDev::new(128);
    crate::mkfs::format(&mut base).expect("mkfs");
    let (d1, d2, old) = {
        let mut fs = Fs::open(&mut base).expect("open");
        let d1 = fs.create_dir(ROOT_NODE_ID, b"d1").expect("mkdir d1");
        let d2 = fs.create_dir(ROOT_NODE_ID, b"d2").expect("mkdir d2");
        let f = fs.create_file(d1, b"f").expect("create f");
        fs.write_at(f, 0, b"moving").expect("write f");
        let g = fs.create_file(d1, b"g").expect("create g");
        fs.write_at(g, 0, b"replacing").expect("write g");
        let old = fs.create_file(d2, b"old").expect("create old");
        fs.write_at(old, 0, b"replaced").expect("write old");
        (d1, d2, old)
    };
    // Covers the old-name removal failing, its undo failing too, and the
    // final node write going through again.
    check_every_fault_window(&base, "rename /d1/f -> /d2/f", &[], |fs| {
        let _ = fs.rename(d1, b"f", d2, b"f");
    });
    check_every_fault_window(&base, "rename /d1/g -> /d2/old (replace)", &[old], |fs| {
        let _ = fs.rename(d1, b"g", d2, b"old");
    });
}

#[test]
fn create_error_paths_never_leave_a_dangling_name() {
    let mut base = VecBlockDev::new(128);
    crate::mkfs::format(&mut base).expect("mkfs");
    let sub_id = {
        let mut fs = Fs::open(&mut base).expect("open");
        fs.create_dir(ROOT_NODE_ID, b"sub").expect("mkdir")
    };
    // A rolled-back node under a name that landed would show as a dirent
    // naming an unused node (names_per_node counts it, link_count is 0).
    check_every_fault_window(&base, "create /sub/n", &[], |fs| {
        let _ = fs.create_file(sub_id, b"n");
    });
    check_every_fault_window(&base, "symlink /sub/l", &[], |fs| {
        let _ = fs.create_symlink(sub_id, b"l", b"/sub/target");
    });
}

#[test]
fn create_child_rejects_a_target_on_a_non_symlink() {
    let mut dev = VecBlockDev::new(128);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let mut fs = Fs::open(&mut dev).expect("open");
    assert!(matches!(
        fs.create_child(ROOT_NODE_ID, b"f", crate::format::NODE_KIND_FILE, b"x", None),
        Err(FsError::Invalid)
    ));
    assert!(matches!(
        fs.create_child(ROOT_NODE_ID, b"d", NODE_KIND_DIR, b"x", None),
        Err(FsError::Invalid)
    ));
    assert!(matches!(fs.lookup_path(b"/f"), Err(FsError::NotFound)));
    assert!(matches!(fs.lookup_path(b"/d"), Err(FsError::NotFound)));
}

/// fsck repair lowers a link_count only after a walk that read every
/// dirent. Here /a has two names (/a and /sub/b) and an over-count of 3.
/// On a clean volume repair sets it to 2. With /sub/b's slot unreadable
/// (flags != 0, so the walk skips it and counts a bad extent) the walk
/// sees only one name: lowering to 1 would leave /sub/b uncovered, so
/// repair must leave the count alone.
#[test]
fn fsck_repair_lowers_a_link_count_only_after_a_complete_walk() {
    let mut base = VecBlockDev::new(128);
    crate::mkfs::format(&mut base).expect("mkfs");
    let (a_id, sub_id) = {
        let mut fs = Fs::open(&mut base).expect("open");
        let sub_id = fs.create_dir(ROOT_NODE_ID, b"sub").expect("mkdir");
        let a_id = fs.create_file(ROOT_NODE_ID, b"a").expect("create");
        fs.link(a_id, sub_id, b"b").expect("link");
        let mut node = fs.read_node(a_id).expect("read a");
        node.link_count = 3;
        fs.write_node(a_id, &node).expect("over-count a");
        (a_id, sub_id)
    };

    // Control: a complete walk lowers the over-count to the two names.
    let mut clean = clone_dev(&base);
    {
        let mut fs = Fs::open(&mut clean).expect("open clean");
        let report = fs.fsck(true).expect("fsck clean");
        assert_eq!(report.bad_extents, 0);
        assert_eq!(fs.read_node_raw(a_id).expect("read a").link_count, 2);
    }

    // Corrupt /sub/b's slot (slot 0 of /sub's only DDIR block).
    let mut damaged = clone_dev(&base);
    let dir_lba = {
        let fs = Fs::open(&mut damaged).expect("open damaged");
        let sub = fs.read_node(sub_id).expect("read sub");
        assert_eq!(sub.child_count, 1);
        sub.extents[0].block
    };
    let flags_off = crate::format::DIRENT_BLOCK_HEADER_BYTES + 6;
    damaged.blocks[dir_lba as usize][flags_off] = 1;
    let mut fs = Fs::open(&mut damaged).expect("open damaged");
    let report = fs.fsck(true).expect("fsck damaged");
    assert!(report.bad_extents > 0, "the skipped slot must count as a bad extent");
    assert!(report.link_count_mismatch > 0);
    assert_eq!(
        fs.read_node_raw(a_id).expect("read a").link_count,
        3,
        "fsck repair lowered a link_count after an incomplete dirent walk"
    );
}

/// A commit fails before its txn commits, and the CRC-table reload that
/// should drop the CRC it staged fails too. The in-memory table then holds
/// a CRC for a node block that never changed, so the `Fs` must refuse
/// every later metadata write (here a flush and a create) instead of
/// persisting it.
#[test]
fn failed_resync_after_a_failed_commit_stops_later_metadata_writes() {
    let mut base = VecBlockDev::new(128);
    crate::mkfs::format(&mut base).expect("mkfs");
    let a_id = {
        let mut fs = Fs::open(&mut base).expect("open");
        fs.create_file(ROOT_NODE_ID, b"a").expect("create")
    };
    // Write 0 (the node txn's first journal slot) fails; after it, read 0
    // (the replay's descriptor read) works and read 1 (the CRC-table
    // reload) fails.
    let mut dev = FaultDev::new(&base, 0, 1, false);
    dev.read_skip = 1;
    dev.read_len = 1;
    {
        let mut fs = Fs::open(&mut dev).expect("open fault fs");
        let mut node = fs.read_node(a_id).expect("read a");
        node.link_count += 1;
        assert!(fs.write_node(a_id, &node).is_err(), "the node txn must fail");
        assert!(fs.meta_stale, "a failed CRC-table reload must mark the metadata stale");
        assert!(matches!(fs.sync(), Err(FsError::Io)));
        assert!(matches!(fs.create_file(ROOT_NODE_ID, b"z"), Err(FsError::Io)));
    }
    assert_eq!(dev.writes, 1, "a metadata write went out after the failed resync");
    let mut fs = Fs::open(&mut dev.inner).expect("reopen");
    let report = fs.fsck(false).expect("fsck");
    assert_eq!(report.block_crc_mismatch, 0, "a stale CRC reached the disk");
    assert_eq!(fs.read_node(a_id).expect("read a").link_count, 1);
    assert!(matches!(fs.lookup_path(b"/z"), Err(FsError::NotFound)));
}
