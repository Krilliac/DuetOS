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
    duetfs_create_path, duetfs_fsck, duetfs_lookup, duetfs_mkfs, duetfs_rename, duetfs_rename_noreplace, DuetFsDevice,
    DuetFsFsckReport, DuetFsLookupResult,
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
