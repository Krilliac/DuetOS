// Hosted tests: concurrent FFI calls on one shared device (B5) and the
// no-replace rename entry point.
//
// Each FFI call opens its own `Fs` over the device. Without the metadata
// lock (meta_lock.rs) two creates running at once both scan the node table,
// pick the same free inode and publish over each other. The device below
// yields inside every block transfer so the threads interleave inside one
// call the way preempted / SMP kernel tasks do.

use core::ffi::c_void;
use std::collections::HashSet;
use std::sync::Mutex;
use std::vec::Vec;

use crate::ffi::{
    duetfs_create_path, duetfs_fsck, duetfs_lookup, duetfs_mkfs, duetfs_probe, duetfs_read_file, duetfs_rename,
    duetfs_rename_noreplace, duetfs_truncate, duetfs_write_at, DuetFsDevice, DuetFsFsckReport, DuetFsLookupResult,
};
use crate::format::{BLOCK_SIZE, NODE_KIND_FILE};

const STATUS_OK: u32 = 0;
const STATUS_NOT_FOUND: u32 = 2;
const STATUS_NAME_EXISTS: u32 = 6;

/// Block store shared by every thread. One std mutex per transfer keeps
/// single block copies whole (the kernel's bounce-buffer mutex does the
/// same); it does NOT serialize whole FFI calls.
struct SharedDev {
    blocks: Mutex<Vec<[u8; BLOCK_SIZE]>>,
}

unsafe extern "C" fn shared_read_cb(cookie: *mut c_void, lba: u32, dst: *mut u8) -> i32 {
    let dev = unsafe { &*(cookie as *const SharedDev) };
    std::thread::yield_now();
    let blocks = dev.blocks.lock().unwrap();
    let Some(src) = blocks.get(lba as usize) else {
        return -1;
    };
    unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), dst, BLOCK_SIZE) };
    0
}

unsafe extern "C" fn shared_write_cb(cookie: *mut c_void, lba: u32, src: *const u8) -> i32 {
    let dev = unsafe { &*(cookie as *const SharedDev) };
    std::thread::yield_now();
    let mut blocks = dev.blocks.lock().unwrap();
    let Some(dst) = blocks.get_mut(lba as usize) else {
        return -1;
    };
    unsafe { core::ptr::copy_nonoverlapping(src, dst.as_mut_ptr(), BLOCK_SIZE) };
    0
}

fn desc_for(dev: &SharedDev, block_count: u32) -> DuetFsDevice {
    DuetFsDevice {
        cookie: (dev as *const SharedDev).cast_mut().cast::<c_void>(),
        block_count,
        read_only: 0,
        read: Some(shared_read_cb),
        write: Some(shared_write_cb),
        flush: Some(crate::test_support::noop_flush),
        ..DuetFsDevice::NONE
    }
}

/// `DuetFsDevice` holds raw pointers; the shared device outlives every
/// thread (joined before it drops) and all access goes through its mutex.
#[derive(Clone, Copy)]
struct SendDesc(*const DuetFsDevice);
unsafe impl Send for SendDesc {}

fn lookup(desc: &DuetFsDevice, path: &[u8]) -> (u32, DuetFsLookupResult) {
    let mut lr = DuetFsLookupResult {
        kind: 0,
        node_id: 0,
        size_bytes: 0,
        child_count: 0,
        mode: 0,
    };
    let st = unsafe { duetfs_lookup(desc, path.as_ptr(), path.len(), &mut lr) };
    (st, lr)
}

#[test]
fn concurrent_creates_never_share_an_inode() {
    const BLOCKS: u32 = 512;
    const THREADS: usize = 4;
    const PER_THREAD: usize = 6;
    let dev = SharedDev {
        blocks: Mutex::new(alloc::vec![[0u8; BLOCK_SIZE]; BLOCKS as usize]),
    };
    let desc = desc_for(&dev, BLOCKS);
    assert_eq!(unsafe { duetfs_mkfs(&desc) }, STATUS_OK, "mkfs");

    let shared = SendDesc(&desc);
    let results: Vec<(Vec<u8>, u32, u32)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..THREADS)
            .map(|t| {
                scope.spawn(move || {
                    let d = shared;
                    let mut out = Vec::new();
                    for i in 0..PER_THREAD {
                        let mut path = std::format!("/t{t}_{i}").into_bytes();
                        path.push(0);
                        let mut id = 0u32;
                        let st = unsafe { duetfs_create_path(d.0, path.as_ptr(), path.len(), NODE_KIND_FILE, &mut id) };
                        out.push((path, st, id));
                    }
                    out
                })
            })
            .collect();
        handles.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });

    let mut ids = HashSet::new();
    for (path, st, id) in &results {
        assert_eq!(*st, STATUS_OK, "create {:?}", std::str::from_utf8(path));
        assert!(ids.insert(*id), "inode {id} handed to two creates");
        let (lst, lr) = lookup(&desc, path);
        assert_eq!(lst, STATUS_OK, "lookup {:?}", std::str::from_utf8(path));
        assert_eq!(
            lr.node_id,
            *id,
            "{:?} names another file's inode",
            std::str::from_utf8(path)
        );
    }
    let mut report = DuetFsFsckReport::default();
    assert_eq!(unsafe { duetfs_fsck(&desc, 0, &mut report) }, STATUS_OK, "fsck");
    assert_eq!(report.orphan_nodes, 0, "orphan_nodes");
    assert_eq!(report.leaked_blocks, 0, "leaked_blocks");
    assert_eq!(report.missing_blocks, 0, "missing_blocks");
    assert_eq!(report.link_count_mismatch, 0, "link_count_mismatch");
}

#[test]
fn rename_noreplace_refuses_an_existing_target() {
    const BLOCKS: u32 = 128;
    let dev = SharedDev {
        blocks: Mutex::new(alloc::vec![[0u8; BLOCK_SIZE]; BLOCKS as usize]),
    };
    let desc = desc_for(&dev, BLOCKS);
    let a = c"/a".to_bytes_with_nul();
    let b = c"/b".to_bytes_with_nul();
    let c = c"/c".to_bytes_with_nul();
    unsafe {
        assert_eq!(duetfs_mkfs(&desc), STATUS_OK);
        let (mut ida, mut idb) = (0u32, 0u32);
        assert_eq!(
            duetfs_create_path(&desc, a.as_ptr(), a.len(), NODE_KIND_FILE, &mut ida),
            STATUS_OK
        );
        assert_eq!(
            duetfs_create_path(&desc, b.as_ptr(), b.len(), NODE_KIND_FILE, &mut idb),
            STATUS_OK
        );

        // Existing target: refused, both files untouched.
        assert_eq!(
            duetfs_rename_noreplace(&desc, a.as_ptr(), a.len(), b.as_ptr(), b.len()),
            STATUS_NAME_EXISTS
        );
        assert_eq!(lookup(&desc, a).1.node_id, ida);
        assert_eq!(lookup(&desc, b).1.node_id, idb);
        // Same name: still an existing target.
        assert_eq!(
            duetfs_rename_noreplace(&desc, a.as_ptr(), a.len(), a.as_ptr(), a.len()),
            STATUS_NAME_EXISTS
        );

        // Free target: moves.
        assert_eq!(
            duetfs_rename_noreplace(&desc, a.as_ptr(), a.len(), c.as_ptr(), c.len()),
            STATUS_OK
        );
        assert_eq!(lookup(&desc, a).0, STATUS_NOT_FOUND);
        assert_eq!(lookup(&desc, c).1.node_id, ida);

        // The replacing rename keeps its overwrite semantics.
        assert_eq!(
            duetfs_rename(&desc, c.as_ptr(), c.len(), b.as_ptr(), b.len()),
            STATUS_OK
        );
        assert_eq!(lookup(&desc, b).1.node_id, ida);
    }
}

#[test]
fn refused_metadata_lock_fails_the_call_closed() {
    const BLOCKS: u32 = 128;
    const STATUS_INVALID: u32 = 1;
    let dev = SharedDev {
        blocks: Mutex::new(alloc::vec![[0u8; BLOCK_SIZE]; BLOCKS as usize]),
    };
    let desc = desc_for(&dev, BLOCKS);
    let a = c"/a".to_bytes_with_nul();
    assert_eq!(unsafe { duetfs_mkfs(&desc) }, STATUS_OK);

    // The kernel refuses the lock to a caller inside a critical section; the
    // call must fail without touching the volume, never run unlocked.
    crate::meta_lock::set_refuse_for_test(true);
    let mut id = 0u32;
    let st = unsafe { duetfs_create_path(&desc, a.as_ptr(), a.len(), NODE_KIND_FILE, &mut id) };
    // Probe reports "could not look" (2), never "not DuetFS" (0).
    let probe_refused = unsafe { duetfs_probe(&desc) };
    crate::meta_lock::set_refuse_for_test(false);
    assert_eq!(st, STATUS_INVALID);
    assert_eq!(probe_refused, 2, "refused probe");
    assert_eq!(unsafe { duetfs_probe(&desc) }, 1, "probe of a real volume");
    assert_eq!(lookup(&desc, a).0, STATUS_NOT_FOUND);

    // Normal calls proceed again.
    assert_eq!(
        unsafe { duetfs_create_path(&desc, a.as_ptr(), a.len(), NODE_KIND_FILE, &mut id) },
        STATUS_OK
    );
}

#[test]
fn per_call_cap_bounds_work_not_file_size() {
    // Largest image (128 MiB): room for files far past one 4 MiB transfer.
    const BLOCKS: u32 = crate::format::MAX_TOTAL_BLOCKS;
    const STATUS_INVALID: u32 = 1;
    const MIB: u32 = 1024 * 1024;
    let dev = SharedDev {
        blocks: Mutex::new(alloc::vec![[0u8; BLOCK_SIZE]; BLOCKS as usize]),
    };
    let desc = desc_for(&dev, BLOCKS);
    let f = c"/f".to_bytes_with_nul();
    let mut id = 0u32;
    assert_eq!(unsafe { duetfs_mkfs(&desc) }, STATUS_OK);
    assert_eq!(
        unsafe { duetfs_create_path(&desc, f.as_ptr(), f.len(), NODE_KIND_FILE, &mut id) },
        STATUS_OK
    );

    // A 4 KiB write at 4 MiB (a hole of exactly the hole-fill cap): past the
    // per-call cap as an offset, inside it as work. The file grows past 4 MiB.
    let page = alloc::vec![0x5Au8; 4096];
    let mut wrote = 0usize;
    let st = unsafe { duetfs_write_at(&desc, id, 4 * MIB, page.as_ptr().cast(), page.len(), &mut wrote) };
    assert_eq!(st, STATUS_OK, "4 KiB write at 4 MiB");
    assert_eq!(wrote, 4096);
    assert_eq!(lookup(&desc, f).1.size_bytes, 4 * MIB + 4096);

    // One 5 MiB transfer exceeds the per-call work cap: refused whole.
    let big = alloc::vec![0u8; 5 * MIB as usize];
    let st = unsafe { duetfs_write_at(&desc, id, 0, big.as_ptr().cast(), big.len(), &mut wrote) };
    assert_eq!(st, STATUS_INVALID, "single 5 MiB write");
    assert_eq!(lookup(&desc, f).1.size_bytes, 4 * MIB + 4096);

    // Truncate to 100 MiB works while the volume has room.
    assert_eq!(
        unsafe { duetfs_truncate(&desc, id, 100 * MIB) },
        STATUS_OK,
        "truncate to 100 MiB"
    );
    assert_eq!(lookup(&desc, f).1.size_bytes, 100 * MIB);

    // An end offset past the u32 format limit is refused (no wrap).
    let two = [1u8, 2u8];
    let st = unsafe { duetfs_write_at(&desc, id, u32::MAX - 1, two.as_ptr().cast(), 2, &mut wrote) };
    assert_eq!(st, STATUS_INVALID, "write ending past u32::MAX");
    assert_eq!(lookup(&desc, f).1.size_bytes, 100 * MIB);
}

#[test]
fn write_past_eof_refuses_an_oversized_hole_without_touching_the_file() {
    // 32 MiB image: an 8 MiB hole would fit, so only the cap can refuse it.
    const BLOCKS: u32 = 8192;
    const STATUS_HOLE_TOO_LARGE: u32 = 17;
    const MIB: u32 = 1024 * 1024;
    let dev = SharedDev {
        blocks: Mutex::new(alloc::vec![[0u8; BLOCK_SIZE]; BLOCKS as usize]),
    };
    let desc = desc_for(&dev, BLOCKS);
    let f = c"/h".to_bytes_with_nul();
    let mut id = 0u32;
    assert_eq!(unsafe { duetfs_mkfs(&desc) }, STATUS_OK);
    assert_eq!(
        unsafe { duetfs_create_path(&desc, f.as_ptr(), f.len(), NODE_KIND_FILE, &mut id) },
        STATUS_OK
    );

    // Hole of 8 MiB (and the first byte past the 4 MiB cap): refused whole.
    // Nothing is written at all: no block allocated (free_blocks in the
    // superblock unchanged), no metadata touched - the image is identical.
    let image_before = dev.blocks.lock().unwrap().clone();
    let mut wrote = 123usize;
    for offset in [8 * MIB, 4 * MIB + 1] {
        let st = unsafe { duetfs_write_at(&desc, id, offset, b"x".as_ptr().cast(), 1, &mut wrote) };
        assert_eq!(st, STATUS_HOLE_TOO_LARGE, "hole to offset {offset}");
        assert_eq!(wrote, 0, "refused write reports no bytes");
        assert_eq!(lookup(&desc, f).1.size_bytes, 0, "file untouched");
        assert!(
            *dev.blocks.lock().unwrap() == image_before,
            "refused write to offset {offset} changed the volume image"
        );
    }

    // A hole inside the cap still zero-fills and the byte lands.
    let st = unsafe { duetfs_write_at(&desc, id, MIB, b"x".as_ptr().cast(), 1, &mut wrote) };
    assert_eq!(st, STATUS_OK);
    assert_eq!(wrote, 1);
    assert_eq!(lookup(&desc, f).1.size_bytes, MIB + 1);
    let mut probe = [0xFFu8; 2];
    let mut got = 0usize;
    let st = unsafe { duetfs_read_file(&desc, id, MIB - 1, probe.as_mut_ptr().cast(), 2, &mut got) };
    assert_eq!(st, STATUS_OK);
    assert_eq!(got, 2);
    assert_eq!(probe, [0u8, b'x'], "hole reads as zeros");

    // The same distance measured from the live EOF is what counts: extending
    // by appending in steps never trips the cap.
    let st = unsafe { duetfs_write_at(&desc, id, 5 * MIB, b"y".as_ptr().cast(), 1, &mut wrote) };
    assert_eq!(st, STATUS_OK, "hole of 4 MiB - 1 from the live EOF");
}
