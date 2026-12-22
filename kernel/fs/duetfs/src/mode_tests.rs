// Hosted tests for DuetFS POSIX mode storage (owner decision 2026-12-13):
//   - a node with no stored mode (every pre-2026-12-13 v9 node: the word
//     at offset 28 was reserved and always 0) reads its kind's default;
//   - set_mode / create_with_mode store `mode & 0o7777`, survive a remount,
//     keep the kind and the data, and leave fsck clean;
//   - symlinks, unused nodes, stray bits and read-only devices are refused;
//   - a malformed mode word fails node validation (fail closed);
//   - the FFI surface (create_path_mode, node_mode, set_mode, set_mode_path);
//   - duetfs_lookup / duetfs_lookup_follow carry the mode, so a stat costs
//     one Fs::open (it took two when the mode was a separate node_mode call).

use core::ffi::c_void;

use crate::block_dev::BlockDevice;
use crate::ffi::{
    duetfs_create_path, duetfs_create_path_mode, duetfs_create_symlink, duetfs_fsck, duetfs_link, duetfs_lookup,
    duetfs_lookup_follow, duetfs_mkfs, duetfs_node_mode, duetfs_set_mode, duetfs_set_mode_path,
    duetfs_update_mode_path, DuetFsDevice, DuetFsFsckReport, DuetFsLookupResult,
};
use crate::format::{
    BLOCK_SIZE, NODES_PER_BLOCK, NODE_KIND_DIR, NODE_KIND_FILE, NODE_KIND_SYMLINK, NODE_MODE_STORED, NODE_SIZE,
    ROOT_NODE_ID,
};
use crate::fs::{Fs, FsError, FS_OPENS};
use crate::test_support::VecBlockDev;

const STATUS_OK: u32 = 0;
const STATUS_INVALID: u32 = 1;
const STATUS_NOT_FOUND: u32 = 2;
const STATUS_READ_ONLY: u32 = 11;
const STATUS_SYMLINK_LOOP: u32 = 16;

fn assert_fsck_clean(dev: &mut VecBlockDev) {
    let mut fs = Fs::open(dev).expect("open for fsck");
    let r = fs.fsck(false).expect("fsck");
    assert_eq!(r.leaked_blocks, 0, "leaked_blocks");
    assert_eq!(r.missing_blocks, 0, "missing_blocks");
    assert_eq!(r.orphan_nodes, 0, "orphan_nodes");
    assert_eq!(r.bad_extents, 0, "bad_extents");
    assert_eq!(r.block_crc_mismatch, 0, "block_crc_mismatch");
    assert_eq!(r.link_count_mismatch, 0, "link_count_mismatch");
}

/// The raw little-endian u32 at offset 28 of node `id` (small-image layout:
/// node table at LBA 3).
fn raw_mode_word(dev: &VecBlockDev, id: u32) -> u32 {
    let lba = 3 + id as usize / NODES_PER_BLOCK;
    let off = (id as usize % NODES_PER_BLOCK) * NODE_SIZE + 28;
    u32::from_le_bytes(dev.blocks[lba][off..off + 4].try_into().expect("4 bytes"))
}

fn poke_mode_word(dev: &mut VecBlockDev, id: u32, word: u32) {
    let lba = 3 + id as usize / NODES_PER_BLOCK;
    let off = (id as usize % NODES_PER_BLOCK) * NODE_SIZE + 28;
    dev.blocks[lba][off..off + 4].copy_from_slice(&word.to_le_bytes());
}

#[test]
fn nodes_without_a_stored_mode_read_the_kind_defaults() {
    let mut dev = VecBlockDev::new(128);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let (f, d, l) = {
        let mut fs = Fs::open(&mut dev).expect("open");
        let f = fs.create_file(ROOT_NODE_ID, b"f").expect("create f");
        let d = fs.create_dir(ROOT_NODE_ID, b"d").expect("create d");
        let l = fs.create_symlink(ROOT_NODE_ID, b"l", b"/f").expect("symlink l");
        (f, d, l)
    };
    // On disk these nodes look exactly like a pre-mode v9 image: the word is
    // 0, as the old `reserved` field always was.
    for id in [ROOT_NODE_ID, f, d, l] {
        assert_eq!(raw_mode_word(&dev, id), 0, "node {id} mode word");
    }
    let fs = Fs::open(&mut dev).expect("remount");
    assert_eq!(fs.node_mode(ROOT_NODE_ID).expect("root"), 0o755);
    assert_eq!(fs.node_mode(f).expect("f"), 0o644);
    assert_eq!(fs.node_mode(d).expect("d"), 0o755);
    assert_eq!(fs.node_mode(l).expect("l"), 0o777);
    drop(fs);
    assert_fsck_clean(&mut dev);
}

#[test]
fn set_mode_persists_across_remount_and_keeps_kind_and_data() {
    let mut dev = VecBlockDev::new(128);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let (f, d) = {
        let mut fs = Fs::open(&mut dev).expect("open");
        let f = fs.create_file(ROOT_NODE_ID, b"tool").expect("create");
        assert_eq!(fs.write_at(f, 0, b"#!/bin/sh\n").expect("write"), 10);
        let d = fs.create_dir(ROOT_NODE_ID, b"bin").expect("mkdir");
        fs.set_mode(f, 0o755).expect("chmod 755");
        fs.set_mode(d, 0o1777).expect("chmod 1777 (sticky)");
        (f, d)
    };
    assert_eq!(raw_mode_word(&dev, f), NODE_MODE_STORED | 0o755);
    assert_eq!(raw_mode_word(&dev, d), NODE_MODE_STORED | 0o1777);
    {
        let mut fs = Fs::open(&mut dev).expect("remount");
        assert_eq!(fs.node_mode(f).expect("f"), 0o755);
        assert_eq!(fs.node_mode(d).expect("d"), 0o1777);
        let node = fs.read_node(f).expect("node");
        assert_eq!(node.kind, NODE_KIND_FILE);
        assert_eq!(node.size_bytes, 10);
        let mut back = [0u8; 10];
        assert_eq!(fs.read_at(f, 0, &mut back).expect("read"), 10);
        assert_eq!(&back, b"#!/bin/sh\n");
        // setuid / setgid survive; a mode of 0 is a stored 0, not the default.
        fs.set_mode(f, 0o6750).expect("chmod 6750");
        fs.set_mode(d, 0).expect("chmod 0");
    }
    let fs = Fs::open(&mut dev).expect("remount 2");
    assert_eq!(fs.node_mode(f).expect("f"), 0o6750);
    assert_eq!(fs.node_mode(d).expect("d"), 0);
    assert_eq!(fs.read_node(d).expect("d node").kind, NODE_KIND_DIR);
    drop(fs);
    assert_fsck_clean(&mut dev);
}

#[test]
fn create_with_mode_stores_the_mode_from_the_start() {
    let mut dev = VecBlockDev::new(128);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let (f, d) = {
        let mut fs = Fs::open(&mut dev).expect("open");
        let f = fs
            .create_with_mode(ROOT_NODE_ID, b"secret", NODE_KIND_FILE, 0o600)
            .expect("create 600");
        let d = fs
            .create_with_mode(ROOT_NODE_ID, b"priv", NODE_KIND_DIR, 0o700)
            .expect("mkdir 700");
        (f, d)
    };
    let mut fs = Fs::open(&mut dev).expect("remount");
    assert_eq!(fs.node_mode(f).expect("f"), 0o600);
    assert_eq!(fs.node_mode(d).expect("d"), 0o700);
    // A file created inside the 0700 directory still works (modes are not
    // enforced; authority is capability-based).
    fs.create_file(d, b"inner").expect("create in 0700 dir");
    assert!(matches!(
        fs.create_with_mode(ROOT_NODE_ID, b"l", NODE_KIND_SYMLINK, 0o777),
        Err(FsError::Invalid)
    ));
    assert!(matches!(
        fs.create_with_mode(ROOT_NODE_ID, b"x", NODE_KIND_FILE, 0o10644),
        Err(FsError::Invalid)
    ));
    assert!(matches!(fs.lookup_path(b"/x"), Err(FsError::NotFound)));
    assert!(matches!(
        fs.create_with_mode(ROOT_NODE_ID, b"secret", NODE_KIND_FILE, 0o644),
        Err(FsError::NameExists)
    ));
    drop(fs);
    assert_fsck_clean(&mut dev);
}

#[test]
fn set_mode_refuses_symlinks_unused_nodes_stray_bits_and_read_only() {
    let mut dev = VecBlockDev::new(128);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let (f, l) = {
        let mut fs = Fs::open(&mut dev).expect("open");
        let f = fs.create_file(ROOT_NODE_ID, b"f").expect("create");
        let l = fs.create_symlink(ROOT_NODE_ID, b"l", b"/f").expect("symlink");
        assert!(matches!(fs.set_mode(l, 0o700), Err(FsError::Invalid)));
        assert!(matches!(fs.set_mode(f, 0o10000), Err(FsError::Invalid)));
        assert!(matches!(fs.set_mode(f, 0o100755), Err(FsError::Invalid)));
        assert!(matches!(fs.set_mode(40, 0o755), Err(FsError::NotFound)));
        assert!(matches!(fs.node_mode(40), Err(FsError::NotFound)));
        (f, l)
    };
    assert_eq!(raw_mode_word(&dev, f), 0);
    assert_eq!(raw_mode_word(&dev, l), 0);
    dev.read_only = true;
    {
        let mut fs = Fs::open(&mut dev).expect("read-only open");
        assert!(matches!(fs.set_mode(f, 0o755), Err(FsError::ReadOnly)));
        assert_eq!(fs.node_mode(f).expect("mode still readable"), 0o644);
    }
    dev.read_only = false;
    assert_eq!(raw_mode_word(&dev, f), 0);
}

#[test]
fn a_malformed_mode_word_fails_node_validation() {
    let mut dev = VecBlockDev::new(128);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let (f, l) = {
        let mut fs = Fs::open(&mut dev).expect("open");
        let f = fs.create_file(ROOT_NODE_ID, b"f").expect("create");
        let l = fs.create_symlink(ROOT_NODE_ID, b"l", b"/f").expect("symlink");
        (f, l)
    };
    // Bits outside STORED | 0o7777, perm bits without STORED, and a stored
    // mode on a symlink are all refused rather than misread.
    for (id, word) in [
        (f, NODE_MODE_STORED | 0x1_0000),
        (f, 0o644),
        (l, NODE_MODE_STORED | 0o777),
    ] {
        poke_mode_word(&mut dev, id, word);
        let fs = Fs::open(&mut dev).expect("open");
        assert!(fs.read_node(id).is_err(), "node {id} word {word:#x} accepted");
        drop(fs);
        poke_mode_word(&mut dev, id, 0);
    }
    let fs = Fs::open(&mut dev).expect("open");
    assert_eq!(fs.node_mode(f).expect("restored"), 0o644);
}

#[test]
fn rename_hard_link_and_snapshot_keep_the_mode_on_the_node() {
    let mut dev = VecBlockDev::new(128);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let f = {
        let mut fs = Fs::open(&mut dev).expect("open");
        let f = fs.create_file(ROOT_NODE_ID, b"a").expect("create");
        fs.set_mode(f, 0o750).expect("chmod");
        fs.link(f, ROOT_NODE_ID, b"b").expect("link");
        fs.rename(ROOT_NODE_ID, b"a", ROOT_NODE_ID, b"c").expect("rename");
        f
    };
    crate::snapshot::create(&mut dev, 1).expect("snapshot");
    {
        let mut fs = Fs::open(&mut dev).expect("open");
        assert_eq!(fs.lookup_path(b"/c").expect("/c").node_id, f);
        assert_eq!(fs.lookup_path(b"/b").expect("/b").node_id, f);
        assert_eq!(fs.node_mode(f).expect("mode"), 0o750);
        fs.set_mode(f, 0o700).expect("chmod after snapshot");
    }
    crate::snapshot::restore(&mut dev).expect("restore");
    let fs = Fs::open(&mut dev).expect("open");
    assert_eq!(fs.node_mode(f).expect("mode after restore"), 0o750);
}

unsafe extern "C" fn vec_read_cb(cookie: *mut c_void, lba: u32, dst: *mut u8) -> i32 {
    let dev = unsafe { &*(cookie as *const VecBlockDev) };
    let slice = unsafe { core::slice::from_raw_parts_mut(dst, BLOCK_SIZE) };
    if dev.read_block(lba, slice).is_ok() {
        0
    } else {
        -1
    }
}

unsafe extern "C" fn vec_write_cb(cookie: *mut c_void, lba: u32, src: *const u8) -> i32 {
    let dev = unsafe { &mut *(cookie as *mut VecBlockDev) };
    let slice = unsafe { core::slice::from_raw_parts(src, BLOCK_SIZE) };
    if dev.write_block(lba, slice).is_ok() {
        0
    } else {
        -1
    }
}

#[test]
fn ffi_mode_roundtrip() {
    let mut backing = VecBlockDev::new(128);
    let mut desc = DuetFsDevice {
        cookie: (&mut backing as *mut VecBlockDev).cast::<c_void>(),
        block_count: 128,
        read_only: 0,
        read: Some(vec_read_cb),
        write: Some(vec_write_cb),
        flush: Some(crate::test_support::noop_flush),
        ..DuetFsDevice::NONE
    };
    let plain = c"/plain".to_bytes_with_nul();
    let script = c"/script".to_bytes_with_nul();
    let dir = c"/dir".to_bytes_with_nul();
    let link = c"/link".to_bytes_with_nul();
    let hard = c"/hard".to_bytes_with_nul();
    let bad = c"/bad".to_bytes_with_nul();
    let missing = c"/missing".to_bytes_with_nul();
    let target = c"/script".to_bytes();
    unsafe {
        assert_eq!(duetfs_mkfs(&desc), STATUS_OK);
        let (mut plain_id, mut script_id, mut dir_id, mut link_id, mut id) = (0u32, 0u32, 0u32, 0u32, 0u32);
        assert_eq!(
            duetfs_create_path(&desc, plain.as_ptr(), plain.len(), NODE_KIND_FILE, &mut plain_id),
            STATUS_OK
        );
        assert_eq!(
            duetfs_create_path_mode(
                &desc,
                script.as_ptr(),
                script.len(),
                NODE_KIND_FILE,
                0o640,
                &mut script_id
            ),
            STATUS_OK
        );
        assert_eq!(
            duetfs_create_path_mode(&desc, dir.as_ptr(), dir.len(), NODE_KIND_DIR, 0o711, &mut dir_id),
            STATUS_OK
        );
        assert_eq!(
            duetfs_create_path_mode(&desc, bad.as_ptr(), bad.len(), NODE_KIND_FILE, 0o100644, &mut id),
            STATUS_INVALID
        );
        assert_eq!(
            duetfs_create_symlink(
                &desc,
                link.as_ptr(),
                link.len(),
                target.as_ptr(),
                target.len(),
                &mut link_id
            ),
            STATUS_OK
        );
        let mut mode = 0u32;
        assert_eq!(duetfs_node_mode(&desc, plain_id, &mut mode), STATUS_OK);
        assert_eq!(mode, 0o644);
        assert_eq!(duetfs_node_mode(&desc, script_id, &mut mode), STATUS_OK);
        assert_eq!(mode, 0o640);
        assert_eq!(duetfs_node_mode(&desc, dir_id, &mut mode), STATUS_OK);
        assert_eq!(mode, 0o711);
        assert_eq!(duetfs_node_mode(&desc, link_id, &mut mode), STATUS_OK);
        assert_eq!(mode, 0o777);
        assert_eq!(duetfs_node_mode(&desc, 50, &mut mode), STATUS_NOT_FOUND);
        assert_eq!(duetfs_node_mode(&desc, plain_id, core::ptr::null_mut()), STATUS_INVALID);

        // chmod through the symlink reaches the target; the link keeps 0777.
        assert_eq!(duetfs_set_mode_path(&desc, link.as_ptr(), link.len(), 0o755), STATUS_OK);
        assert_eq!(duetfs_node_mode(&desc, script_id, &mut mode), STATUS_OK);
        assert_eq!(mode, 0o755);
        assert_eq!(duetfs_node_mode(&desc, link_id, &mut mode), STATUS_OK);
        assert_eq!(mode, 0o777);
        assert_eq!(
            duetfs_set_mode_path(&desc, missing.as_ptr(), missing.len(), 0o755),
            STATUS_NOT_FOUND
        );
        assert_eq!(
            duetfs_set_mode_path(&desc, plain.as_ptr(), plain.len(), 0o20644),
            STATUS_INVALID
        );

        // A hard link names the same node, so it shares the mode.
        assert_eq!(
            duetfs_link(&desc, plain.as_ptr(), plain.len(), hard.as_ptr(), hard.len()),
            STATUS_OK
        );
        assert_eq!(duetfs_set_mode(&desc, plain_id, 0o4711), STATUS_OK);
        assert_eq!(duetfs_set_mode_path(&desc, hard.as_ptr(), hard.len(), 0o751), STATUS_OK);
        assert_eq!(duetfs_node_mode(&desc, plain_id, &mut mode), STATUS_OK);
        assert_eq!(mode, 0o751);
        assert_eq!(duetfs_set_mode(&desc, link_id, 0o700), STATUS_INVALID);

        // Masked chmod (Win32 READONLY): clear every write bit, then set owner-write back.
        assert_eq!(
            duetfs_update_mode_path(&desc, plain.as_ptr(), plain.len(), 0o222, 0),
            STATUS_OK
        );
        assert_eq!(duetfs_node_mode(&desc, plain_id, &mut mode), STATUS_OK);
        assert_eq!(mode, 0o551);
        assert_eq!(
            duetfs_update_mode_path(&desc, plain.as_ptr(), plain.len(), 0, 0o200),
            STATUS_OK
        );
        assert_eq!(duetfs_node_mode(&desc, plain_id, &mut mode), STATUS_OK);
        assert_eq!(mode, 0o751);
        // Setuid / sticky bits and overlapping masks are refused and change nothing.
        assert_eq!(
            duetfs_update_mode_path(&desc, plain.as_ptr(), plain.len(), 0, 0o4000),
            STATUS_INVALID
        );
        assert_eq!(
            duetfs_update_mode_path(&desc, plain.as_ptr(), plain.len(), 0o200, 0o200),
            STATUS_INVALID
        );
        assert_eq!(
            duetfs_update_mode_path(&desc, missing.as_ptr(), missing.len(), 0o222, 0),
            STATUS_NOT_FOUND
        );
        assert_eq!(duetfs_node_mode(&desc, plain_id, &mut mode), STATUS_OK);
        assert_eq!(mode, 0o751);

        // The masked update follows no symlink: the caller expands symlinks
        // inside its own root first, so a symlink here was swapped in later.
        // A final symlink and a symlinked directory are both refused and
        // neither the link nor what it points at changes.
        assert_eq!(
            duetfs_update_mode_path(&desc, link.as_ptr(), link.len(), 0o222, 0),
            STATUS_SYMLINK_LOOP
        );
        assert_eq!(duetfs_node_mode(&desc, script_id, &mut mode), STATUS_OK);
        assert_eq!(mode, 0o755);
        assert_eq!(duetfs_node_mode(&desc, link_id, &mut mode), STATUS_OK);
        assert_eq!(mode, 0o777);
        let inner = c"/dir/inner".to_bytes_with_nul();
        let via_dlink = c"/dlink/inner".to_bytes_with_nul();
        let dlink = c"/dlink".to_bytes_with_nul();
        let dlink_target = c"/dir".to_bytes();
        let (mut inner_id, mut dlink_id) = (0u32, 0u32);
        assert_eq!(
            duetfs_create_path(&desc, inner.as_ptr(), inner.len(), NODE_KIND_FILE, &mut inner_id),
            STATUS_OK
        );
        assert_eq!(
            duetfs_create_symlink(
                &desc,
                dlink.as_ptr(),
                dlink.len(),
                dlink_target.as_ptr(),
                dlink_target.len(),
                &mut dlink_id
            ),
            STATUS_OK
        );
        assert_eq!(
            duetfs_update_mode_path(&desc, via_dlink.as_ptr(), via_dlink.len(), 0o222, 0),
            STATUS_SYMLINK_LOOP
        );
        assert_eq!(duetfs_node_mode(&desc, inner_id, &mut mode), STATUS_OK);
        assert_eq!(mode, 0o644);
        assert_eq!(
            duetfs_update_mode_path(&desc, inner.as_ptr(), inner.len(), 0o222, 0),
            STATUS_OK
        );
        assert_eq!(duetfs_node_mode(&desc, inner_id, &mut mode), STATUS_OK);
        assert_eq!(mode, 0o444);

        let mut rep = DuetFsFsckReport::default();
        assert_eq!(duetfs_fsck(&desc, 0, &mut rep), STATUS_OK);
        assert_eq!(
            rep.leaked_blocks + rep.missing_blocks + rep.orphan_nodes + rep.bad_extents,
            0
        );
        assert_eq!(rep.block_crc_mismatch + rep.link_count_mismatch, 0);

        desc.read_only = 1;
        assert_eq!(duetfs_set_mode(&desc, plain_id, 0o600), STATUS_READ_ONLY);
        assert_eq!(
            duetfs_set_mode_path(&desc, plain.as_ptr(), plain.len(), 0o600),
            STATUS_READ_ONLY
        );
        assert_eq!(
            duetfs_update_mode_path(&desc, plain.as_ptr(), plain.len(), 0o222, 0),
            STATUS_READ_ONLY
        );
        assert_eq!(duetfs_node_mode(&desc, plain_id, &mut mode), STATUS_OK);
        assert_eq!(mode, 0o751);
    }
}

fn fs_opens() -> u64 {
    FS_OPENS.with(|n| n.get())
}

const MISS: DuetFsLookupResult = DuetFsLookupResult {
    kind: u32::MAX,
    node_id: 0,
    size_bytes: 0,
    child_count: 0,
    mode: 0,
};

#[test]
fn lookup_carries_the_mode_so_a_stat_is_one_open() {
    let mut backing = VecBlockDev::new(128);
    let desc = DuetFsDevice {
        cookie: (&mut backing as *mut VecBlockDev).cast::<c_void>(),
        block_count: 128,
        read_only: 0,
        read: Some(vec_read_cb),
        write: Some(vec_write_cb),
        flush: Some(crate::test_support::noop_flush),
        ..DuetFsDevice::NONE
    };
    let plain = c"/plain".to_bytes_with_nul();
    let exe = c"/exe".to_bytes_with_nul();
    let dir = c"/dir".to_bytes_with_nul();
    let link = c"/link".to_bytes_with_nul();
    let missing = c"/missing".to_bytes_with_nul();
    let target = c"/exe".to_bytes();
    unsafe {
        assert_eq!(duetfs_mkfs(&desc), STATUS_OK);
        let (mut plain_id, mut exe_id, mut dir_id, mut link_id) = (0u32, 0u32, 0u32, 0u32);
        assert_eq!(
            duetfs_create_path(&desc, plain.as_ptr(), plain.len(), NODE_KIND_FILE, &mut plain_id),
            STATUS_OK
        );
        assert_eq!(
            duetfs_create_path_mode(&desc, exe.as_ptr(), exe.len(), NODE_KIND_FILE, 0o4750, &mut exe_id),
            STATUS_OK
        );
        assert_eq!(
            duetfs_create_path_mode(&desc, dir.as_ptr(), dir.len(), NODE_KIND_DIR, 0o700, &mut dir_id),
            STATUS_OK
        );
        assert_eq!(
            duetfs_create_symlink(
                &desc,
                link.as_ptr(),
                link.len(),
                target.as_ptr(),
                target.len(),
                &mut link_id
            ),
            STATUS_OK
        );

        // The pre-fix stat: lookup, then node_mode -- two opens.
        let mut lr = MISS;
        let mut mode = 0u32;
        let before = fs_opens();
        assert_eq!(duetfs_lookup(&desc, exe.as_ptr(), exe.len(), &mut lr), STATUS_OK);
        assert_eq!(duetfs_node_mode(&desc, lr.node_id, &mut mode), STATUS_OK);
        assert_eq!(fs_opens() - before, 2);
        assert_eq!(mode, 0o4750);

        // The stat now: the lookup alone, one open, same mode.
        let before = fs_opens();
        assert_eq!(duetfs_lookup(&desc, exe.as_ptr(), exe.len(), &mut lr), STATUS_OK);
        assert_eq!(fs_opens() - before, 1);
        assert_eq!((lr.node_id, lr.mode), (exe_id, 0o4750));

        for (path, id, want) in [(plain, plain_id, 0o644), (dir, dir_id, 0o700)] {
            let before = fs_opens();
            assert_eq!(duetfs_lookup(&desc, path.as_ptr(), path.len(), &mut lr), STATUS_OK);
            assert_eq!(fs_opens() - before, 1);
            assert_eq!((lr.node_id, lr.mode), (id, want));
        }

        // lstat reports the link node's 0777; stat follows it to the target.
        assert_eq!(duetfs_lookup(&desc, link.as_ptr(), link.len(), &mut lr), STATUS_OK);
        assert_eq!((lr.node_id, lr.mode), (link_id, 0o777));
        let before = fs_opens();
        assert_eq!(
            duetfs_lookup_follow(&desc, link.as_ptr(), link.len(), &mut lr),
            STATUS_OK
        );
        assert_eq!(fs_opens() - before, 1);
        assert_eq!((lr.node_id, lr.mode), (exe_id, 0o4750));

        // A chmod shows up in the next lookup; a miss reports mode 0.
        assert_eq!(duetfs_set_mode(&desc, plain_id, 0o600), STATUS_OK);
        assert_eq!(duetfs_lookup(&desc, plain.as_ptr(), plain.len(), &mut lr), STATUS_OK);
        assert_eq!(lr.mode, 0o600);
        lr.mode = 0o777;
        assert_eq!(
            duetfs_lookup(&desc, missing.as_ptr(), missing.len(), &mut lr),
            STATUS_NOT_FOUND
        );
        assert_eq!((lr.kind, lr.mode), (u32::MAX, 0));
    }
}
