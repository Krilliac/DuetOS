// Hosted unit + adversarial tests for DuetFS Wave 6 Slice 1:
//   - Separate dirent table (`DDIR` blocks, 56 fixed 72-byte slots per 4 KiB)
//   - Hard links with distinct names (same-dir & cross-dir), name-based unlink,
//     POSIX rename (same-dir, cross-dir, replacement, dir moves, cycle check)
//   - Multi-block directory growth, lookup, paged readdir, shrink, re-insert,
//     and spillover into `Node::indirect_extent_block` (9+ fragmented extents)
//   - Snapshot + CoW safety across multi-block & indirect directory mutations
//     and journal crash recovery
//   - Backward compatibility with legacy `[u32; 1024]` directory blocks and
//     transparent CoW migration to `DDIR` on first mutation
//   - Fail-closed rejection of crafted/corrupt `DDIR` metadata and blocks

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::ffi::c_void;

use crate::block_dev::{BlockDevice, BlockError, BlockResult};
use crate::crc32::crc32;
use crate::ffi::{
    duetfs_create_path, duetfs_fsck, duetfs_link, duetfs_lookup, duetfs_mkfs, duetfs_node_link_count, duetfs_node_size,
    duetfs_readdir, duetfs_rename, duetfs_truncate, duetfs_unlink_path, duetfs_write_at, duetfs_write_at_no_hole,
    DuetFsDevice, DuetFsDirEntry, DuetFsFsckReport, DuetFsLookupResult,
};
use crate::format::{
    is_valid_dirent_name, DirentBlock, DiskLayout, Extent, IndirectExtentBlock, Node, BLOCK_SIZE,
    CRC_ENTRIES_PER_BLOCK, CRC_TABLE_LBA, DIRENT_BLOCK_HEADER_BYTES, DIRENT_BLOCK_MAGIC, DIRENT_SLOTS_PER_BLOCK,
    DIRENT_SLOT_BYTES, DIR_MAX_CHILDREN, JOURNAL_STATE_COMMITTED, MAX_INLINE_EXTENTS, MAX_TOTAL_EXTENTS, NAME_MAX,
    NODES_PER_BLOCK, NODE_COUNT, NODE_KIND_DIR, NODE_KIND_FILE, NODE_KIND_SYMLINK, NODE_KIND_UNUSED, NODE_SIZE,
    ROOT_NODE_ID,
};
use crate::fs::{Fs, FsError};
use crate::ops_dir::{count_duplicate_dirent_names, DirentDupKey};
use crate::test_support::VecBlockDev;

fn assert_clean(report: &crate::fsck::FsckReport) {
    assert_eq!(report.leaked_blocks, 0, "leaked_blocks");
    assert_eq!(report.missing_blocks, 0, "missing_blocks");
    assert_eq!(report.orphan_nodes, 0, "orphan_nodes");
    assert_eq!(report.bad_extents, 0, "bad_extents");
    assert_eq!(report.block_crc_mismatch, 0, "block_crc_mismatch");
    assert_eq!(report.link_count_mismatch, 0, "link_count_mismatch");
}

fn update_block_crc(dev: &mut VecBlockDev, lba: u32) {
    let crc = crc32(&dev.blocks[lba as usize]);
    let crc_blk = CRC_TABLE_LBA + lba / CRC_ENTRIES_PER_BLOCK;
    let off = ((lba % CRC_ENTRIES_PER_BLOCK) as usize) * 4;
    dev.blocks[crc_blk as usize][off..off + 4].copy_from_slice(&crc.to_le_bytes());
}

fn write_raw_node_with_crc(dev: &mut VecBlockDev, layout: &DiskLayout, node_id: u32, node: &Node) {
    let lba = layout.node_table_lba + node_id / (NODES_PER_BLOCK as u32);
    let off = (node_id as usize % NODES_PER_BLOCK) * NODE_SIZE;
    let raw = unsafe { core::slice::from_raw_parts((node as *const Node).cast::<u8>(), NODE_SIZE) };
    dev.blocks[lba as usize][off..off + NODE_SIZE].copy_from_slice(raw);
    update_block_crc(dev, lba);
}

fn collect_readdir_names<D: BlockDevice + ?Sized>(fs: &Fs<'_, D>, dir_id: u32, page_size: usize) -> Vec<(String, u32)> {
    let mut out = Vec::new();
    let mut start = 0u32;
    loop {
        let mut got = 0usize;
        let n = fs
            .readdir(dir_id, start, page_size, |e| {
                let s = core::str::from_utf8(&e.name[..e.name_len as usize])
                    .expect("utf8 name")
                    .into();
                out.push((s, e.node_id));
                got += 1;
            })
            .expect("readdir");
        assert_eq!(n, got);
        if n == 0 {
            break;
        }
        start += n as u32;
    }
    out
}

/// Convert an existing single-block directory on disk into a valid legacy
/// `[u32; 1024]` directory block (`size_bytes = child_count * 4`, valid CRCs)
/// containing the given child node IDs.
fn synthesize_legacy_dir(dev: &mut VecBlockDev, dir_id: u32, child_ids: &[u32]) {
    let (layout, mut dir) = {
        let fs = Fs::open(dev).expect("open");
        (*fs.layout(), fs.read_node(dir_id).expect("read dir"))
    };
    assert_eq!(dir.kind, NODE_KIND_DIR);
    assert_eq!(dir.extent_count, 1);
    assert_eq!(dir.extents[0].blocks, 1);
    let dir_lba = dir.extents[0].block;

    let mut raw_blk = [0u8; BLOCK_SIZE];
    for (i, &cid) in child_ids.iter().enumerate() {
        let off = i * 4;
        raw_blk[off..off + 4].copy_from_slice(&cid.to_le_bytes());
    }
    dev.blocks[dir_lba as usize] = raw_blk;
    update_block_crc(dev, dir_lba);

    dir.child_count = child_ids.len() as u32;
    dir.size_bytes = (child_ids.len() as u32) * 4;
    write_raw_node_with_crc(dev, &layout, dir_id, &dir);
}

struct CrashDev {
    inner: VecBlockDev,
    journal_lba: u32,
    after_commit: bool,
    armed: bool,
    saw_commit: bool,
    /// COMMITTED descriptor writes let through untouched before the crash
    /// logic engages (skips an operation's earlier transactions).
    commits_to_pass: u32,
}

impl CrashDev {
    fn new(inner: VecBlockDev, journal_lba: u32, after_commit: bool) -> Self {
        Self {
            inner,
            journal_lba,
            after_commit,
            armed: false,
            saw_commit: false,
            commits_to_pass: 0,
        }
    }
}

impl BlockDevice for CrashDev {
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
            let is_commit = lba == self.journal_lba
                && src.len() >= 8
                && u32::from_le_bytes([src[4], src[5], src[6], src[7]]) == JOURNAL_STATE_COMMITTED;
            if is_commit && !self.saw_commit && self.commits_to_pass > 0 {
                self.commits_to_pass -= 1;
                return self.inner.write_block(lba, src);
            }
            if !self.after_commit && is_commit {
                self.saw_commit = true;
                return Err(BlockError::Io);
            }
            if self.after_commit {
                if self.saw_commit {
                    return Err(BlockError::Io);
                }
                if is_commit {
                    self.saw_commit = true;
                }
            }
        }
        self.inner.write_block(lba, src)
    }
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

// =========================================================================
// 1. Hard links with distinct names (same-dir & cross-dir) + unlink + readdir
// =========================================================================

#[test]
fn hard_links_distinct_names_same_and_cross_dir_unlink_and_reclaim() {
    let mut dev = VecBlockDev::new(128);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let mut fs = Fs::open(&mut dev).expect("open");

    let free_initial = fs.free_blocks();
    let sub_id = fs.create_dir(ROOT_NODE_ID, b"sub").expect("mkdir /sub");
    let a_id = fs.create_file(ROOT_NODE_ID, b"a").expect("create /a");
    fs.write_at(a_id, 0, b"initial-payload").expect("write /a");

    // Distinct-name hard links in SAME dir and DIFFERENT dir.
    fs.link(a_id, ROOT_NODE_ID, b"b").expect("link /a -> /b");
    fs.link(a_id, sub_id, b"c").expect("link /a -> /sub/c");

    // Duplicate name in same dir rejected; directory hard link rejected.
    assert!(matches!(fs.link(a_id, ROOT_NODE_ID, b"b"), Err(FsError::NameExists)));
    assert!(matches!(fs.link(sub_id, ROOT_NODE_ID, b"sub2"), Err(FsError::Invalid)));

    // Inode metadata: link_count == 3, Node::name still original "a" (never clobbered).
    let inode = fs.read_node(a_id).expect("read inode");
    assert_eq!(inode.link_count, 3);
    assert_eq!(inode.name_bytes(), b"a");

    // Lookups resolve all three paths to the same inode.
    assert_eq!(fs.lookup_path(b"/a").expect("/a").node_id, a_id);
    assert_eq!(fs.lookup_path(b"/b").expect("/b").node_id, a_id);
    assert_eq!(fs.lookup_path(b"/sub/c").expect("/sub/c").node_id, a_id);

    // Write via /sub/c, read back via /b.
    let c_id = fs.lookup_path(b"/sub/c").expect("lookup /sub/c").node_id;
    fs.write_at(c_id, 0, b"updated-via-c!!").expect("write via c");
    let mut buf = [0u8; 32];
    let n = fs
        .read_at(fs.lookup_path(b"/b").expect("b").node_id, 0, &mut buf)
        .expect("read via b");
    assert_eq!(&buf[..n as usize], b"updated-via-c!!");

    // readdir returns each dirent's own name (never child.name).
    let mut root_names = collect_readdir_names(&fs, ROOT_NODE_ID, 2);
    root_names.sort();
    assert_eq!(
        root_names,
        vec![
            (String::from("a"), a_id),
            (String::from("b"), a_id),
            (String::from("sub"), sub_id),
        ]
    );
    let sub_names = collect_readdir_names(&fs, sub_id, 4);
    assert_eq!(sub_names, vec![(String::from("c"), a_id)]);
    assert_clean(&fs.fsck(false).expect("fsck with 3 links"));

    // Unlink /a: removes ONLY "a" dirent; /b and /sub/c survive with link_count == 2!
    fs.unlink(ROOT_NODE_ID, b"a").expect("unlink /a");
    assert!(matches!(fs.lookup_path(b"/a"), Err(FsError::NotFound)));
    assert_eq!(fs.lookup_path(b"/b").expect("/b survives").node_id, a_id);
    assert_eq!(fs.lookup_path(b"/sub/c").expect("/sub/c survives").node_id, a_id);
    assert_eq!(fs.read_node(a_id).expect("inode after unlink /a").link_count, 2);
    assert_clean(&fs.fsck(false).expect("fsck after unlink /a"));

    // Unlink /b: /sub/c still survives and keeps data intact!
    fs.unlink(ROOT_NODE_ID, b"b").expect("unlink /b");
    assert!(matches!(fs.lookup_path(b"/b"), Err(FsError::NotFound)));
    let n2 = fs
        .read_at(fs.lookup_path(b"/sub/c").expect("c").node_id, 0, &mut buf)
        .expect("read c");
    assert_eq!(&buf[..n2 as usize], b"updated-via-c!!");
    assert_eq!(fs.read_node(a_id).expect("inode after unlink /b").link_count, 1);
    assert_clean(&fs.fsck(false).expect("fsck after unlink /b"));

    // Unlink last link /sub/c and /sub -> inode becomes UNUSED & all blocks reclaimed!
    fs.unlink(sub_id, b"c").expect("unlink /sub/c");
    assert_eq!(fs.read_node(a_id).expect("freed inode").kind, NODE_KIND_UNUSED);
    fs.unlink(ROOT_NODE_ID, b"sub").expect("unlink /sub");
    assert_eq!(fs.free_blocks(), free_initial);
    assert_clean(&fs.fsck(false).expect("fsck after full reclaim"));
}

#[test]
fn unlink_original_parent_after_cross_dir_hardlink_reparents_and_stays_fsck_clean() {
    let mut dev = VecBlockDev::new(128);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let mut fs = Fs::open(&mut dev).expect("open");

    let d1 = fs.create_dir(ROOT_NODE_ID, b"d1").expect("mkdir d1");
    let d2 = fs.create_dir(ROOT_NODE_ID, b"d2").expect("mkdir d2");
    let f = fs.create_file(d1, b"orig").expect("create /d1/orig");
    fs.write_at(f, 0, b"survives-rmdir-d1").expect("write");
    fs.link(f, d2, b"alias").expect("link /d2/alias");

    // Remove /d1/orig and then remove /d1 itself!
    fs.unlink(d1, b"orig").expect("unlink /d1/orig");
    assert_eq!(fs.read_node(f).expect("read f").parent_id, d2);
    fs.unlink(ROOT_NODE_ID, b"d1").expect("rmdir /d1");

    let mut buf = [0u8; 32];
    let n = fs
        .read_at(fs.lookup_path(b"/d2/alias").expect("alias").node_id, 0, &mut buf)
        .expect("read");
    assert_eq!(&buf[..n as usize], b"survives-rmdir-d1");
    assert_clean(&fs.fsck(false).expect("fsck clean with 0 orphans"));
}

// =========================================================================
// 2. Rename (same-dir, cross-dir, hard links, POSIX replacement, dir moves, FFI)
// =========================================================================

#[test]
fn rename_hard_links_and_posix_replacements_same_and_cross_dir() {
    let mut dev = VecBlockDev::new(128);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let mut fs = Fs::open(&mut dev).expect("open");

    let sub = fs.create_dir(ROOT_NODE_ID, b"sub").expect("mkdir sub");
    let d2 = fs.create_dir(ROOT_NODE_ID, b"d2").expect("mkdir d2");

    // Hard-linked file: /a, /b, /sub/c -> same inode.
    let f1 = fs.create_file(ROOT_NODE_ID, b"a").expect("create /a");
    fs.write_at(f1, 0, b"hello-f1").expect("write f1");
    fs.link(f1, ROOT_NODE_ID, b"b").expect("link /b");
    fs.link(f1, sub, b"c").expect("link /sub/c");

    // Same-dir rename /a -> /a2 preserves /b, /sub/c, and link_count == 3.
    fs.rename(ROOT_NODE_ID, b"a", ROOT_NODE_ID, b"a2")
        .expect("rename /a -> /a2");
    assert!(matches!(fs.lookup_path(b"/a"), Err(FsError::NotFound)));
    assert_eq!(fs.lookup_path(b"/a2").expect("/a2").node_id, f1);
    assert_eq!(fs.lookup_path(b"/b").expect("/b").node_id, f1);
    assert_eq!(fs.lookup_path(b"/sub/c").expect("/sub/c").node_id, f1);
    assert_eq!(fs.read_node(f1).expect("f1").link_count, 3);
    assert_clean(&fs.fsck(false).expect("fsck after same-dir rename"));

    // POSIX: renaming hard link onto another hard link to the SAME inode is a no-op.
    fs.rename(ROOT_NODE_ID, b"a2", ROOT_NODE_ID, b"b")
        .expect("rename same-inode no-op");
    assert_eq!(fs.lookup_path(b"/a2").expect("/a2 still exists").node_id, f1);
    assert_eq!(fs.lookup_path(b"/b").expect("/b still exists").node_id, f1);
    assert_eq!(fs.read_node(f1).expect("f1").link_count, 3);

    // Cross-dir rename /a2 -> /d2/a3 preserves /b and /sub/c.
    fs.rename(ROOT_NODE_ID, b"a2", d2, b"a3").expect("rename /a2 -> /d2/a3");
    assert!(matches!(fs.lookup_path(b"/a2"), Err(FsError::NotFound)));
    assert_eq!(fs.lookup_path(b"/d2/a3").expect("/d2/a3").node_id, f1);
    assert_eq!(fs.lookup_path(b"/b").expect("/b").node_id, f1);
    assert_eq!(fs.read_node(f1).expect("f1").link_count, 3);
    assert_clean(&fs.fsck(false).expect("fsck after cross-dir rename"));

    // Same-dir replacement of a distinct single-link file frees the victim's blocks cleanly.
    let victim = fs.create_file(ROOT_NODE_ID, b"victim").expect("create victim");
    fs.write_at(victim, 0, &[0x55u8; 2 * BLOCK_SIZE]).expect("write victim");
    let free_before_replace = fs.free_blocks();
    let keep = fs.create_file(ROOT_NODE_ID, b"keep").expect("create keep");
    fs.write_at(keep, 0, b"winner").expect("write keep");
    fs.rename(ROOT_NODE_ID, b"keep", ROOT_NODE_ID, b"victim")
        .expect("same-dir replace");
    assert!(matches!(fs.lookup_path(b"/keep"), Err(FsError::NotFound)));
    assert_eq!(fs.lookup_path(b"/victim").expect("replaced victim").node_id, keep);
    assert_eq!(fs.read_node(victim).expect("victim unused").kind, NODE_KIND_UNUSED);
    assert_eq!(fs.free_blocks(), free_before_replace + 1); // +2 victim blocks - 1 keep block
    assert_clean(&fs.fsck(false).expect("fsck after same-dir replace"));

    // Cross-dir replacement of a multi-link target decrements victim link_count only.
    let multi = fs.create_file(d2, b"m1").expect("create /d2/m1");
    fs.write_at(multi, 0, b"multi-data").expect("write m1");
    fs.link(multi, ROOT_NODE_ID, b"m2").expect("link /m2");
    fs.rename(ROOT_NODE_ID, b"victim", d2, b"m1")
        .expect("cross-dir replace multi-link");
    assert_eq!(fs.lookup_path(b"/d2/m1").expect("/d2/m1").node_id, keep);
    assert_eq!(fs.lookup_path(b"/m2").expect("/m2 survives").node_id, multi);
    assert_eq!(fs.read_node(multi).expect("multi").link_count, 1);
    assert_eq!(fs.read_node(multi).expect("multi").parent_id, ROOT_NODE_ID);
    assert_clean(&fs.fsck(false).expect("fsck after cross-dir replace"));

    // Directory rename: cross-dir move updates parent_id; cycle prevented; type/non-empty guards enforced.
    let nested = fs.create_dir(sub, b"nested").expect("mkdir /sub/nested");
    assert!(matches!(
        fs.rename(ROOT_NODE_ID, b"sub", nested, b"loop"),
        Err(FsError::Invalid)
    ));
    assert!(matches!(
        fs.rename(ROOT_NODE_ID, b"sub", ROOT_NODE_ID, b"m2"),
        Err(FsError::NotADir)
    ));
    assert!(matches!(
        fs.rename(ROOT_NODE_ID, b"m2", ROOT_NODE_ID, b"sub"),
        Err(FsError::NotAFile)
    ));
    assert!(matches!(
        fs.rename(ROOT_NODE_ID, b"d2", ROOT_NODE_ID, b"sub"),
        Err(FsError::DirNotEmpty)
    ));
    // Empty dir can be replaced by another dir.
    let empty_tgt = fs.create_dir(ROOT_NODE_ID, b"empty_tgt").expect("mkdir /empty_tgt");
    fs.rename(sub, b"nested", ROOT_NODE_ID, b"empty_tgt")
        .expect("rename dir over empty dir");
    assert_eq!(fs.lookup_path(b"/empty_tgt").expect("/empty_tgt").node_id, nested);
    assert_eq!(fs.read_node(nested).expect("nested").parent_id, ROOT_NODE_ID);
    assert_eq!(
        fs.read_node(empty_tgt).expect("old empty_tgt freed").kind,
        NODE_KIND_UNUSED
    );
    assert_clean(&fs.fsck(false).expect("fsck after dir rename"));
}

#[test]
fn ffi_link_rename_readdir_roundtrip() {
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
    let alpha = c"/alpha".to_bytes_with_nul();
    let beta = c"/beta".to_bytes_with_nul();
    let gamma = c"/gamma".to_bytes_with_nul();
    unsafe {
        assert_eq!(duetfs_mkfs(&desc), 0);
        let mut fid = 0u32;
        assert_eq!(
            duetfs_create_path(&desc, alpha.as_ptr(), alpha.len(), NODE_KIND_FILE, &mut fid),
            0
        );
        assert_eq!(
            duetfs_link(&desc, alpha.as_ptr(), alpha.len(), beta.as_ptr(), beta.len()),
            0
        );
        assert_eq!(
            duetfs_rename(&desc, alpha.as_ptr(), alpha.len(), gamma.as_ptr(), gamma.len()),
            0
        );

        let mut lr = DuetFsLookupResult {
            kind: 0,
            node_id: 0,
            size_bytes: 0,
            child_count: 0,
            mode: 0,
        };
        assert_eq!(duetfs_lookup(&desc, alpha.as_ptr(), alpha.len(), &mut lr), 2); // NotFound
        assert_eq!(duetfs_lookup(&desc, beta.as_ptr(), beta.len(), &mut lr), 0);
        assert_eq!(lr.node_id, fid);
        assert_eq!(duetfs_lookup(&desc, gamma.as_ptr(), gamma.len(), &mut lr), 0);
        assert_eq!(lr.node_id, fid);

        let mut dents = core::mem::zeroed::<[DuetFsDirEntry; 4]>();
        let mut count = 0usize;
        assert_eq!(
            duetfs_readdir(&desc, ROOT_NODE_ID, 0, dents.as_mut_ptr(), 4, &mut count),
            0
        );
        assert_eq!(count, 2);
        let mut names: Vec<String> = (0..count)
            .map(|i| {
                core::str::from_utf8(&dents[i].name[..dents[i].name_len as usize])
                    .expect("utf8")
                    .into()
            })
            .collect();
        names.sort();
        assert_eq!(names, vec![String::from("beta"), String::from("gamma")]);

        // Two names (beta, gamma) link the node.
        let mut links = 0u32;
        assert_eq!(duetfs_node_link_count(&desc, fid, &mut links), 0);
        assert_eq!(links, 2);
        assert_eq!(duetfs_node_link_count(&desc, fid, core::ptr::null_mut()), 1); // Invalid

        assert_eq!(duetfs_unlink_path(&desc, beta.as_ptr(), beta.len()), 0);
        assert_eq!(duetfs_lookup(&desc, gamma.as_ptr(), gamma.len(), &mut lr), 0);
        assert_eq!(lr.node_id, fid);
        assert_eq!(duetfs_node_link_count(&desc, fid, &mut links), 0);
        assert_eq!(links, 1);

        let mut rep = DuetFsFsckReport::default();
        assert_eq!(duetfs_fsck(&desc, 0, &mut rep), 0);
        assert_eq!(rep.leaked_blocks, 0);
        assert_eq!(rep.missing_blocks, 0);
        assert_eq!(rep.orphan_nodes, 0);
        assert_eq!(rep.bad_extents, 0);
        assert_eq!(rep.block_crc_mismatch, 0);
        assert_eq!(rep.link_count_mismatch, 0);
    }
}

#[test]
fn duetfs_node_size_tracks_live_writes_and_truncates() {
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
    unsafe {
        assert_eq!(duetfs_mkfs(&desc), 0);
        let path = b"/size.bin\0";
        let mut fid = 0u32;
        assert_eq!(
            duetfs_create_path(&desc, path.as_ptr(), path.len(), NODE_KIND_FILE, &mut fid),
            0
        );

        let mut sz = 0xFFFFu32;
        assert_eq!(duetfs_node_size(&desc, fid, &mut sz), 0);
        assert_eq!(sz, 0);
        assert_eq!(duetfs_node_size(&desc, fid, core::ptr::null_mut()), 1); // Invalid

        let payload = b"twelve-bytes";
        let mut wrote = 0usize;
        assert_eq!(
            duetfs_write_at(&desc, fid, 0, payload.as_ptr().cast(), payload.len(), &mut wrote),
            0
        );
        assert_eq!(wrote, 12);
        assert_eq!(duetfs_node_size(&desc, fid, &mut sz), 0);
        assert_eq!(sz, 12);

        assert_eq!(duetfs_truncate(&desc, fid, 4), 0);
        assert_eq!(duetfs_node_size(&desc, fid, &mut sz), 0);
        assert_eq!(sz, 4);

        assert_eq!(duetfs_unlink_path(&desc, path.as_ptr(), path.len()), 0);
        assert_eq!(duetfs_node_size(&desc, fid, &mut sz), 2); // NotFound (unused node)
    }
}

#[test]
fn duetfs_write_at_no_hole_refuses_past_live_eof_atomically() {
    // 1) Fs::write_at_no_hole directly: refuses offset > size_bytes (both
    //    non-empty and zero-length), permits offset == size_bytes (append).
    let mut dev = VecBlockDev::new(128);
    crate::mkfs::format(&mut dev).expect("mkfs");
    {
        let mut fs = Fs::open(&mut dev).expect("open");
        let fid = fs.create_file(ROOT_NODE_ID, b"nohole.bin").expect("create");
        assert_eq!(fs.write_at_no_hole(fid, 0, b"0123456789").expect("initial"), 10);
        assert_eq!(fs.write_at_no_hole(fid, 10, b"ABCD").expect("append at eof"), 4);
        assert!(matches!(fs.write_at_no_hole(fid, 15, b"X"), Err(FsError::Invalid)));
        assert!(matches!(fs.write_at_no_hole(fid, 15, b""), Err(FsError::Invalid)));
        assert_eq!(fs.read_node(fid).expect("node").size_bytes, 14);

        // Shrink to 4, then prove a positional write at old offset 6 is refused
        // without creating a zero-filled hole.
        fs.truncate(fid, 4).expect("shrink");
        assert!(matches!(fs.write_at_no_hole(fid, 6, b"ZZ"), Err(FsError::Invalid)));
        assert_eq!(fs.read_node(fid).expect("node after refused").size_bytes, 4);
        assert_eq!(fs.write_at_no_hole(fid, 4, b"EF").expect("append at shrunk eof"), 2);
        let mut buf = [0u8; 16];
        let got = fs.read_at(fid, 0, &mut buf).expect("read");
        assert_eq!(&buf[..got as usize], b"0123EF");
    }

    // 2) FFI duetfs_write_at_no_hole: STATUS_INVALID past live EOF, STATUS_OK at/within EOF.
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
    unsafe {
        assert_eq!(duetfs_mkfs(&desc), 0);
        let path = b"/ffi_nohole.bin\0";
        let mut fid = 0u32;
        assert_eq!(
            duetfs_create_path(&desc, path.as_ptr(), path.len(), NODE_KIND_FILE, &mut fid),
            0
        );
        let mut wrote = 99usize;
        assert_eq!(
            duetfs_write_at_no_hole(&desc, fid, 0, b"hello!".as_ptr().cast(), 6, &mut wrote),
            0
        );
        assert_eq!(wrote, 6);

        // Past EOF (offset 8 > size 6): refused with STATUS_INVALID and wrote=0.
        wrote = 99;
        assert_eq!(
            duetfs_write_at_no_hole(&desc, fid, 8, b"XY".as_ptr().cast(), 2, &mut wrote),
            1 // STATUS_INVALID
        );
        assert_eq!(wrote, 0);
        let mut sz = 0u32;
        assert_eq!(duetfs_node_size(&desc, fid, &mut sz), 0);
        assert_eq!(sz, 6);

        // Shrink to 3, then old offset 5 must fail with STATUS_INVALID (no hole).
        assert_eq!(duetfs_truncate(&desc, fid, 3), 0);
        wrote = 99;
        assert_eq!(
            duetfs_write_at_no_hole(&desc, fid, 5, b"Q".as_ptr().cast(), 1, &mut wrote),
            1 // STATUS_INVALID
        );
        assert_eq!(wrote, 0);
        assert_eq!(duetfs_node_size(&desc, fid, &mut sz), 0);
        assert_eq!(sz, 3);

        // Regular duetfs_write_at still permits zero-filling past EOF for sequential seeks / POSIX pwrite.
        assert_eq!(duetfs_write_at(&desc, fid, 5, b"Q".as_ptr().cast(), 1, &mut wrote), 0);
        assert_eq!(wrote, 1);
        assert_eq!(duetfs_node_size(&desc, fid, &mut sz), 0);
        assert_eq!(sz, 6);
    }
}

// =========================================================================
// 3. Multi-block directory growth, shrink, re-insert, and indirect extents
// =========================================================================

#[test]
fn multi_block_directory_growth_lookup_readdir_shrink_and_reinsert() {
    let mut dev = VecBlockDev::new(256);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let mut fs = Fs::open(&mut dev).expect("open");

    let dir_id = fs.create_dir(ROOT_NODE_ID, b"bigdir").expect("mkdir bigdir");
    let target_id = fs.create_file(ROOT_NODE_ID, b"anchor").expect("create anchor");
    fs.write_at(target_id, 0, b"shared-target").expect("write anchor");

    // Insert 130 distinct named hard links -> 3 directory blocks (56 + 56 + 18).
    const TOTAL: usize = 130;
    for i in 0..TOTAL {
        let name = format!("entry_{i:04}");
        fs.link(target_id, dir_id, name.as_bytes()).expect("link entry");
    }

    let dir_node = fs.read_node(dir_id).expect("read bigdir");
    assert_eq!(dir_node.child_count, TOTAL as u32);
    assert_eq!(dir_node.size_bytes, (TOTAL as u32) * (DIRENT_SLOT_BYTES as u32));
    assert_eq!(fs.node_total_blocks(&dir_node).expect("dir blocks"), 3);
    assert_eq!(fs.read_node(target_id).expect("target").link_count, (TOTAL + 1) as u32);

    // Lookup every single entry across all 3 blocks.
    for i in 0..TOTAL {
        let path = format!("/bigdir/entry_{i:04}");
        let res = fs.lookup_path(path.as_bytes()).expect("lookup entry");
        assert_eq!(res.node_id, target_id);
    }

    // Paged readdir (page size 17 to cross block boundaries unevenly).
    let mut listed = collect_readdir_names(&fs, dir_id, 17);
    listed.sort();
    assert_eq!(listed.len(), TOTAL);
    for (i, (name, nid)) in listed.iter().enumerate() {
        assert_eq!(name, &format!("entry_{i:04}"));
        assert_eq!(*nid, target_id);
    }
    assert_clean(&fs.fsck(false).expect("fsck 3-block dir"));

    // Rename entries across block 0, block 1, and block 2.
    fs.rename(dir_id, b"entry_0000", dir_id, b"renamed_blk0")
        .expect("rename blk0");
    fs.rename(dir_id, b"entry_0060", dir_id, b"renamed_blk1")
        .expect("rename blk1");
    fs.rename(dir_id, b"entry_0129", dir_id, b"renamed_blk2")
        .expect("rename blk2");
    assert_eq!(fs.lookup_path(b"/bigdir/renamed_blk0").expect("r0").node_id, target_id);
    assert_eq!(fs.lookup_path(b"/bigdir/renamed_blk1").expect("r1").node_id, target_id);
    assert_eq!(fs.lookup_path(b"/bigdir/renamed_blk2").expect("r2").node_id, target_id);

    // Delete 80 entries from the front (cross-block swap + shrinking from 3 blocks down to 1 block!).
    fs.unlink(dir_id, b"renamed_blk0").expect("unlink r0");
    fs.unlink(dir_id, b"renamed_blk1").expect("unlink r1");
    fs.unlink(dir_id, b"renamed_blk2").expect("unlink r2");
    for i in 1..78 {
        if i == 60 {
            continue;
        }
        let name = format!("entry_{i:04}");
        fs.unlink(dir_id, name.as_bytes()).expect("unlink entry");
    }
    let remaining = TOTAL - 79; // 51 <= 56 -> fits in 1 block!
    let shrunk = fs.read_node(dir_id).expect("read shrunk dir");
    assert_eq!(shrunk.child_count, remaining as u32);
    assert_eq!(fs.node_total_blocks(&shrunk).expect("shrunk blocks"), 1);
    assert_clean(&fs.fsck(false).expect("fsck shrunk 1-block dir"));

    // Re-insert 20 new entries to grow back to 2 blocks (71 entries).
    for i in 0..20 {
        let name = format!("readd_{i:02}");
        fs.link(target_id, dir_id, name.as_bytes()).expect("readd");
    }
    let regrown = fs.read_node(dir_id).expect("read regrown dir");
    assert_eq!(regrown.child_count, (remaining + 20) as u32);
    assert_eq!(fs.node_total_blocks(&regrown).expect("regrown blocks"), 2);
    assert_eq!(collect_readdir_names(&fs, dir_id, 13).len(), remaining + 20);
    assert_clean(&fs.fsck(false).expect("fsck regrown 2-block dir"));
}

#[test]
fn fragmented_directory_spills_into_indirect_extent_block_and_reclaims_on_shrink() {
    let mut dev = VecBlockDev::new(256);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let mut fs = Fs::open(&mut dev).expect("open");

    let dir_id = fs.create_dir(ROOT_NODE_ID, b"fragdir").expect("mkdir fragdir");
    let target_id = fs.create_file(ROOT_NODE_ID, b"tgt").expect("create tgt");
    let blocker_id = fs.create_file(ROOT_NODE_ID, b"blk").expect("create blocker");

    // Seed blocker with 2 blocks so fragdir's block 0 cannot extend contiguously.
    let mut blocker_off = 0u32;
    fs.write_at(blocker_id, blocker_off, &[0xB1u8; 2 * BLOCK_SIZE])
        .expect("seed blocker");
    blocker_off += 2 * BLOCK_SIZE as u32;

    // Grow fragdir across 9 disjoint 1-block extents (8 inline + 1 indirect!):
    // Each block holds DIRENT_SLOTS_PER_BLOCK = 56 entries; 9 * 56 = 504 entries.
    // Every time a new directory block is allocated, immediately append a 1-block
    // blocker write so the NEXT directory block lands in a strictly disjoint extent!
    const TARGET_BLOCKS: usize = 9;
    const TOTAL_ENTRIES: usize = 8 * DIRENT_SLOTS_PER_BLOCK + 12; // 460 entries -> 9 blocks
    let mut prev_dir_blocks = 1u32;
    for i in 0..TOTAL_ENTRIES {
        let name = format!("f_{i:04}");
        fs.link(target_id, dir_id, name.as_bytes()).expect("link fragmented");
        let dn = fs.read_node(dir_id).expect("read fragdir");
        let cur_blocks = fs.node_total_blocks(&dn).expect("blocks");
        if cur_blocks > prev_dir_blocks {
            prev_dir_blocks = cur_blocks;
            fs.write_at(blocker_id, blocker_off, &[0xB2u8; BLOCK_SIZE])
                .expect("interleave blocker");
            blocker_off += BLOCK_SIZE as u32;
        }
    }

    let dir_node = fs.read_node(dir_id).expect("read indirect dir");
    let exts = fs.load_node_extents(&dir_node).expect("load dir extents");
    assert_eq!(dir_node.child_count, TOTAL_ENTRIES as u32);
    assert_eq!(
        fs.node_total_blocks(&dir_node).expect("total blocks"),
        TARGET_BLOCKS as u32
    );
    assert_eq!(exts.len(), TARGET_BLOCKS, "expected 9 disjoint extents");
    assert_ne!(
        dir_node.indirect_extent_block, 0,
        "directory must use indirect_extent_block"
    );
    assert_clean(&fs.fsck(false).expect("fsck indirect dir"));

    // Verify lookup & readdir across all 9 extents (inline + indirect).
    assert_eq!(fs.lookup_path(b"/fragdir/f_0000").expect("first").node_id, target_id);
    assert_eq!(
        fs.lookup_path(b"/fragdir/f_0447").expect("end inline").node_id,
        target_id
    );
    assert_eq!(
        fs.lookup_path(b"/fragdir/f_0448").expect("first indirect").node_id,
        target_id
    );
    assert_eq!(
        fs.lookup_path(b"/fragdir/f_0459").expect("last indirect").node_id,
        target_id
    );
    assert_eq!(collect_readdir_names(&fs, dir_id, 64).len(), TOTAL_ENTRIES);

    // Rename an entry living inside the indirect extent block (block 8).
    fs.rename(dir_id, b"f_0455", dir_id, b"moved_in_indirect")
        .expect("rename in indirect block");
    assert_eq!(
        fs.lookup_path(b"/fragdir/moved_in_indirect").expect("moved").node_id,
        target_id
    );
    assert_clean(&fs.fsck(false).expect("fsck after indirect rename"));

    // Delete 12 entries so the directory shrinks back to 8 blocks (448 entries)
    // and automatically reclaims its `indirect_extent_block`!
    fs.unlink(dir_id, b"moved_in_indirect").expect("unlink moved");
    for i in 448..TOTAL_ENTRIES {
        if i == 455 {
            continue;
        }
        let name = format!("f_{i:04}");
        fs.unlink(dir_id, name.as_bytes()).expect("unlink indirect entry");
    }
    let shrunk = fs.read_node(dir_id).expect("read reclaimed dir");
    assert_eq!(shrunk.child_count, (8 * DIRENT_SLOTS_PER_BLOCK) as u32);
    assert_eq!(
        shrunk.indirect_extent_block, 0,
        "indirect block must be reclaimed at <= 8 extents"
    );
    assert_eq!(fs.node_total_blocks(&shrunk).expect("blocks"), 8);
    assert_clean(&fs.fsck(false).expect("fsck after indirect reclaim"));
}

// =========================================================================
// 4. Snapshot + CoW safety + crash recovery on multi-block directories
// =========================================================================

#[test]
fn snapshot_cow_preserves_multi_block_directory_across_grow_unlink_rename() {
    let mut dev = VecBlockDev::new(256);
    crate::mkfs::format(&mut dev).expect("mkfs");

    let (dir_id, f1_id, f2_id) = {
        let mut fs = Fs::open(&mut dev).expect("open");
        let dir_id = fs.create_dir(ROOT_NODE_ID, b"snapdir").expect("mkdir");
        let f1 = fs.create_file(ROOT_NODE_ID, b"f1").expect("create f1");
        let f2 = fs.create_file(ROOT_NODE_ID, b"f2").expect("create f2");
        fs.write_at(f1, 0, b"payload-one").expect("write f1");
        fs.write_at(f2, 0, b"payload-two").expect("write f2");
        // 120 entries -> 3 blocks (56 + 56 + 8).
        for i in 0..120 {
            let name = format!("pre_{i:03}");
            let tgt = if i % 2 == 0 { f1 } else { f2 };
            fs.link(tgt, dir_id, name.as_bytes()).expect("link pre");
        }
        assert_clean(&fs.fsck(false).expect("fsck pre-snap"));
        (dir_id, f1, f2)
    };

    crate::snapshot::create(&mut dev, 42_000).expect("snapshot create");

    // Mutate heavily post-snapshot:
    //   - grow to 4 blocks (add 60 entries)
    //   - rename entries in block 0 and block 1
    //   - same-dir replace across blocks (pre_001 -> pre_119)
    //   - unlink entries from block 0, block 1, block 2 (triggering cross-block swaps & CoW!)
    {
        let mut fs = Fs::open(&mut dev).expect("open post-snap");
        for i in 0..60 {
            let name = format!("post_{i:03}");
            fs.link(f1_id, dir_id, name.as_bytes()).expect("link post");
        }
        assert_eq!(
            fs.node_total_blocks(&fs.read_node(dir_id).expect("dir")).expect("blks"),
            4
        );

        fs.rename(dir_id, b"pre_000", dir_id, b"pre_000_renamed")
            .expect("rename pre_000");
        fs.rename(dir_id, b"pre_001", dir_id, b"pre_119")
            .expect("same-dir replace across blocks");
        for i in 2..70 {
            let name = format!("pre_{i:03}");
            fs.unlink(dir_id, name.as_bytes()).expect("unlink post-snap");
        }
        assert_clean(&fs.fsck(false).expect("fsck mutated live"));
    }

    // Restore snapshot -> exact 120 pre-snapshot entries, names, targets, CRCs, and clean fsck!
    crate::snapshot::restore(&mut dev).expect("snapshot restore");
    let mut fs = Fs::open(&mut dev).expect("open restored");
    let dir_node = fs.read_node(dir_id).expect("dir restored");
    assert_eq!(dir_node.child_count, 120);
    assert_eq!(fs.node_total_blocks(&dir_node).expect("restored blocks"), 3);
    assert!(matches!(fs.lookup_path(b"/snapdir/post_000"), Err(FsError::NotFound)));
    assert!(matches!(
        fs.lookup_path(b"/snapdir/pre_000_renamed"),
        Err(FsError::NotFound)
    ));
    for i in 0..120 {
        let path = format!("/snapdir/pre_{i:03}");
        let want_id = if i % 2 == 0 { f1_id } else { f2_id };
        assert_eq!(
            fs.lookup_path(path.as_bytes()).expect("pre entry restored").node_id,
            want_id
        );
    }
    let mut listed = collect_readdir_names(&fs, dir_id, 25);
    listed.sort();
    assert_eq!(listed.len(), 120);
    assert_clean(&fs.fsck(false).expect("fsck post-restore"));
}

#[test]
fn crash_recovery_on_dir_cow_growth_leaves_fs_consistent() {
    for after_commit in [false, true] {
        let mut inner = VecBlockDev::new(128);
        crate::mkfs::format(&mut inner).expect("mkfs");
        let (dir_id, f_id, jlba) = {
            let mut fs = Fs::open(&mut inner).expect("open");
            let dir_id = fs.create_dir(ROOT_NODE_ID, b"cdir").expect("mkdir");
            let f_id = fs.create_file(ROOT_NODE_ID, b"f").expect("create f");
            // Fill block 0 completely (56 entries) so the next link triggers CoW grow to block 1.
            for i in 0..DIRENT_SLOTS_PER_BLOCK {
                let name = format!("e_{i:02}");
                fs.link(f_id, dir_id, name.as_bytes()).expect("fill blk0");
            }
            (dir_id, f_id, fs.layout().journal_lba)
        };

        let mut crash = CrashDev::new(inner, jlba, after_commit);
        crash.armed = true;
        // `link` commits the dir CoW grow and the link_count bump in ONE txn
        // (NodeFold, triage B6); the crash targets that txn.
        {
            let mut fs = Fs::open(&mut crash).expect("open crash dev");
            // `dir_add_child` inside `link` must fail with Io during commit.
            let _ = fs.link(f_id, dir_id, b"trigger_grow");
        }
        crash.armed = false;

        // Re-open replays any committed txn. Either pre-grow (56 entries) or
        // post-grow (57 entries; the dir commit rolled forward cleanly).
        // Verify structural integrity of the directory!
        let mut fs = Fs::open(&mut crash.inner).expect("reopen after crash");
        let dir = fs.read_node(dir_id).expect("read dir after crash");
        let f = fs.read_node(f_id).expect("read f");
        if !after_commit {
            // Crash before the commit: pre-grow state intact (56 entries,
            // 1 block) and the bump never landed either: f keeps exactly its
            // 57 names' count (the root name plus 56 links), fsck clean.
            assert_eq!(dir.child_count, DIRENT_SLOTS_PER_BLOCK as u32);
            assert_eq!(fs.node_total_blocks(&dir).expect("blocks"), 1);
            assert_eq!(f.link_count, DIRENT_SLOTS_PER_BLOCK as u32 + 1);
        } else {
            // Crash after commit before apply: journal rolled forward the dir
            // grow (57 entries, 2 blocks) and the bump with it (58 names).
            assert_eq!(dir.child_count, (DIRENT_SLOTS_PER_BLOCK + 1) as u32);
            assert_eq!(fs.node_total_blocks(&dir).expect("blocks"), 2);
            assert_eq!(
                fs.lookup_path(b"/cdir/trigger_grow").expect("rolled forward").node_id,
                f_id
            );
            assert_eq!(f.link_count, DIRENT_SLOTS_PER_BLOCK as u32 + 2);
        }
        assert_clean(&fs.fsck(false).expect("fsck after crash"));
    }
}

// =========================================================================
// 5. Backward compatibility with legacy `[u32; 1024]` directories
// =========================================================================

#[test]
fn legacy_u32_directory_reads_fscks_and_migrates_transparently_with_snapshot_cow() {
    let mut dev = VecBlockDev::new(128);
    crate::mkfs::format(&mut dev).expect("mkfs");

    let (leg_dir_id, empty_leg_id, f1_id, f2_id) = {
        let mut fs = Fs::open(&mut dev).expect("open");
        let leg_dir = fs.create_dir(ROOT_NODE_ID, b"legacy").expect("mkdir legacy");
        let empty_leg = fs
            .create_dir(ROOT_NODE_ID, b"empty_legacy")
            .expect("mkdir empty_legacy");
        let f1 = fs.create_file(leg_dir, b"one.txt").expect("create one");
        let f2 = fs.create_file(leg_dir, b"two.txt").expect("create two");
        fs.write_at(f1, 0, b"legacy-one").expect("write one");
        fs.write_at(f2, 0, b"legacy-two").expect("write two");
        (leg_dir, empty_leg, f1, f2)
    };

    // Rewrite both directories on disk to pre-Wave-6 legacy `[u32]` format.
    synthesize_legacy_dir(&mut dev, leg_dir_id, &[f1_id, f2_id]);
    synthesize_legacy_dir(&mut dev, empty_leg_id, &[]);

    // Verify legacy detection, lookup, readdir, and clean fsck BEFORE any mutation!
    {
        let mut fs = Fs::open(&mut dev).expect("open legacy image");
        let leg = fs.read_node(leg_dir_id).expect("read legacy dir");
        assert_eq!(leg.size_bytes, 8); // 2 * sizeof(u32)
        let mut raw_blk = [0u8; BLOCK_SIZE];
        fs.read_data_block(leg.extents[0].block, &mut raw_blk)
            .expect("read legacy block");
        assert!(!DirentBlock::has_magic(&raw_blk));

        assert_eq!(fs.lookup_path(b"/legacy/one.txt").expect("one").node_id, f1_id);
        assert_eq!(fs.lookup_path(b"/legacy/two.txt").expect("two").node_id, f2_id);
        assert!(matches!(fs.lookup_path(b"/empty_legacy/nope"), Err(FsError::NotFound)));

        let names = collect_readdir_names(&fs, leg_dir_id, 1);
        assert_eq!(
            names,
            vec![(String::from("one.txt"), f1_id), (String::from("two.txt"), f2_id)]
        );
        assert_eq!(collect_readdir_names(&fs, empty_leg_id, 4).len(), 0);
        assert_clean(&fs.fsck(false).expect("fsck legacy image"));
    }

    // Take a snapshot of the legacy image, then mutate -> must transparently
    // CoW-migrate to DDIR without corrupting the pinned legacy block!
    crate::snapshot::create(&mut dev, 777).expect("snapshot legacy");
    {
        let mut fs = Fs::open(&mut dev).expect("open for migration");
        fs.link(f1_id, leg_dir_id, b"one_alias.txt")
            .expect("link distinct name triggers DDIR migration");
        let upgraded = fs.read_node(leg_dir_id).expect("read upgraded dir");
        assert_eq!(upgraded.child_count, 3);
        assert_eq!(upgraded.size_bytes, 3 * DIRENT_SLOT_BYTES as u32);
        let mut blk = [0u8; BLOCK_SIZE];
        fs.read_data_block(upgraded.extents[0].block, &mut blk)
            .expect("read upgraded blk");
        assert!(DirentBlock::has_magic(&blk));
        assert_eq!(
            fs.lookup_path(b"/legacy/one.txt").expect("one preserved").node_id,
            f1_id
        );
        assert_eq!(
            fs.lookup_path(b"/legacy/two.txt").expect("two preserved").node_id,
            f2_id
        );
        assert_eq!(
            fs.lookup_path(b"/legacy/one_alias.txt").expect("alias works").node_id,
            f1_id
        );
        assert_clean(&fs.fsck(false).expect("fsck post-migration"));
    }

    // Restoring snapshot brings the intact legacy directory back cleanly!
    crate::snapshot::restore(&mut dev).expect("restore legacy snapshot");
    {
        let mut fs = Fs::open(&mut dev).expect("open restored legacy");
        let leg = fs.read_node(leg_dir_id).expect("restored legacy dir");
        assert_eq!(leg.child_count, 2);
        assert_eq!(leg.size_bytes, 8);
        assert_eq!(fs.lookup_path(b"/legacy/one.txt").expect("one").node_id, f1_id);
        assert!(matches!(
            fs.lookup_path(b"/legacy/one_alias.txt"),
            Err(FsError::NotFound)
        ));
        assert_clean(&fs.fsck(false).expect("fsck restored legacy"));
    }
}

// =========================================================================
// 6. Adversarial / corrupt `DDIR` blocks rejected fail-closed
// =========================================================================

fn make_base_dir_volume() -> (VecBlockDev, DiskLayout, u32, u32, u32) {
    let mut dev = VecBlockDev::new(128);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let (layout, dir_id, dir_lba, file_id) = {
        let mut fs = Fs::open(&mut dev).expect("open");
        let d = fs.create_dir(ROOT_NODE_ID, b"tdir").expect("mkdir");
        let f = fs.create_file(d, b"ok.txt").expect("create ok.txt");
        let dn = fs.read_node(d).expect("read d");
        (*fs.layout(), d, dn.extents[0].block, f)
    };
    (dev, layout, dir_id, dir_lba, file_id)
}

#[test]
fn adversarial_ddir_header_and_slot_corruptions_rejected_fail_closed() {
    // (a) Bad entry_count > 56 (57).
    {
        let (mut dev, _layout, dir_id, dir_lba, _fid) = make_base_dir_volume();
        dev.blocks[dir_lba as usize][4..8].copy_from_slice(&((DIRENT_SLOTS_PER_BLOCK + 1) as u32).to_le_bytes());
        update_block_crc(&mut dev, dir_lba);
        let mut fs = Fs::open(&mut dev).expect("open");
        assert!(matches!(fs.readdir(dir_id, 0, 8, |_| {}), Err(FsError::Corrupt)));
        assert!(matches!(fs.lookup_path(b"/tdir/ok.txt"), Err(FsError::Corrupt)));
        assert!(fs.fsck(false).expect("fsck").bad_extents > 0);
    }

    // (b) Non-zero reserved[0] and reserved[1].
    for res_off in [8usize, 12usize] {
        let (mut dev, _layout, dir_id, dir_lba, _fid) = make_base_dir_volume();
        dev.blocks[dir_lba as usize][res_off..res_off + 4].copy_from_slice(&1u32.to_le_bytes());
        update_block_crc(&mut dev, dir_lba);
        let mut fs = Fs::open(&mut dev).expect("open");
        assert!(matches!(fs.readdir(dir_id, 0, 8, |_| {}), Err(FsError::Corrupt)));
        assert!(fs.fsck(false).expect("fsck").bad_extents > 0);
    }

    // (c) Bad DDIR magic on non-empty dir AND on empty dir.
    {
        let (mut dev, _layout, dir_id, dir_lba, _fid) = make_base_dir_volume();
        dev.blocks[dir_lba as usize][0..4].copy_from_slice(b"XDIR");
        update_block_crc(&mut dev, dir_lba);
        let mut fs = Fs::open(&mut dev).expect("open");
        assert!(matches!(fs.readdir(dir_id, 0, 8, |_| {}), Err(FsError::Corrupt)));
        assert!(fs.fsck(false).expect("fsck").bad_extents > 0);
    }
    {
        let mut dev = VecBlockDev::new(64);
        crate::mkfs::format(&mut dev).expect("mkfs");
        let root_lba = Fs::open(&mut dev)
            .expect("open")
            .read_node(ROOT_NODE_ID)
            .expect("root")
            .extents[0]
            .block;
        dev.blocks[root_lba as usize][0..4].copy_from_slice(b"XDIR");
        update_block_crc(&mut dev, root_lba);
        let mut fs = Fs::open(&mut dev).expect("open");
        assert!(matches!(fs.readdir(ROOT_NODE_ID, 0, 8, |_| {}), Err(FsError::Corrupt)));
        assert!(fs.fsck(false).expect("fsck").bad_extents > 0);
    }

    // (d) Bad name_len (0 and 65) and non-zero slot flags.
    for (bad_len, bad_flags) in [(0u16, 0u16), ((NAME_MAX + 1) as u16, 0u16), (6u16, 1u16)] {
        let (mut dev, _layout, dir_id, dir_lba, _fid) = make_base_dir_volume();
        let off = DIRENT_BLOCK_HEADER_BYTES;
        dev.blocks[dir_lba as usize][off + 4..off + 6].copy_from_slice(&bad_len.to_le_bytes());
        dev.blocks[dir_lba as usize][off + 6..off + 8].copy_from_slice(&bad_flags.to_le_bytes());
        update_block_crc(&mut dev, dir_lba);
        let mut fs = Fs::open(&mut dev).expect("open");
        assert!(matches!(fs.readdir(dir_id, 0, 8, |_| {}), Err(FsError::Corrupt)));
        assert!(fs.fsck(false).expect("fsck").bad_extents > 0);
    }

    // (e) Forbidden dirent names: ".", "..", "a/b", "a\0b", "a:b".
    for bad_name in [b"." as &[u8], b"..", b"a/b", b"a\0b", b"a:b"] {
        let (mut dev, _layout, dir_id, dir_lba, _fid) = make_base_dir_volume();
        let off = DIRENT_BLOCK_HEADER_BYTES;
        dev.blocks[dir_lba as usize][off + 4..off + 6].copy_from_slice(&(bad_name.len() as u16).to_le_bytes());
        dev.blocks[dir_lba as usize][off + 8..off + 8 + NAME_MAX].fill(0);
        dev.blocks[dir_lba as usize][off + 8..off + 8 + bad_name.len()].copy_from_slice(bad_name);
        update_block_crc(&mut dev, dir_lba);
        let mut fs = Fs::open(&mut dev).expect("open");
        assert!(matches!(fs.readdir(dir_id, 0, 8, |_| {}), Err(FsError::Corrupt)));
        assert!(fs.fsck(false).expect("fsck").bad_extents > 0);
    }

    // (f) Invalid node_id (>= NODE_COUNT) and dangling UNUSED node_id.
    {
        let (mut dev, _layout, dir_id, dir_lba, _fid) = make_base_dir_volume();
        let off = DIRENT_BLOCK_HEADER_BYTES;
        dev.blocks[dir_lba as usize][off..off + 4].copy_from_slice(&NODE_COUNT.to_le_bytes());
        update_block_crc(&mut dev, dir_lba);
        let mut fs = Fs::open(&mut dev).expect("open");
        assert!(matches!(fs.readdir(dir_id, 0, 8, |_| {}), Err(FsError::Corrupt)));
        assert!(fs.fsck(false).expect("fsck").bad_extents > 0);
    }
    {
        let (mut dev, _layout, dir_id, dir_lba, _fid) = make_base_dir_volume();
        let off = DIRENT_BLOCK_HEADER_BYTES;
        // Node 60 is UNUSED on a freshly created volume.
        dev.blocks[dir_lba as usize][off..off + 4].copy_from_slice(&60u32.to_le_bytes());
        update_block_crc(&mut dev, dir_lba);
        let mut fs = Fs::open(&mut dev).expect("open");
        assert!(matches!(fs.readdir(dir_id, 0, 8, |_| {}), Err(FsError::Corrupt)));
        assert!(fs.fsck(false).expect("fsck").bad_extents > 0);
    }

    // (g) child_count mismatch (block entry_count != dir.child_count).
    {
        let (mut dev, layout, dir_id, _dir_lba, _fid) = make_base_dir_volume();
        let mut dn = Fs::open(&mut dev).expect("open").read_node(dir_id).expect("dir");
        dn.child_count = 2;
        dn.size_bytes = 2 * DIRENT_SLOT_BYTES as u32;
        write_raw_node_with_crc(&mut dev, &layout, dir_id, &dn);
        let mut fs = Fs::open(&mut dev).expect("open");
        assert!(matches!(fs.readdir(dir_id, 0, 8, |_| {}), Err(FsError::Corrupt)));
        assert!(fs.fsck(false).expect("fsck").bad_extents > 0);
    }

    // (h) link_count mismatch caught by fsck.
    {
        let (mut dev, layout, _dir_id, _dir_lba, fid) = make_base_dir_volume();
        let mut fnode = Fs::open(&mut dev).expect("open").read_node(fid).expect("file");
        fnode.link_count = 5;
        write_raw_node_with_crc(&mut dev, &layout, fid, &fnode);
        let mut fs = Fs::open(&mut dev).expect("open");
        let rep = fs.fsck(false).expect("fsck link_count mismatch");
        assert_eq!(rep.link_count_mismatch, 1);
    }
}

#[test]
fn adversarial_duplicate_names_across_two_blocks_and_overlapping_dir_extents_rejected() {
    // 1. Duplicate name across block 0 and block 1 of a 2-block directory.
    {
        let mut dev = VecBlockDev::new(128);
        crate::mkfs::format(&mut dev).expect("mkfs");
        let (dir_id, lba1) = {
            let mut fs = Fs::open(&mut dev).expect("open");
            let d = fs.create_dir(ROOT_NODE_ID, b"dupdir").expect("mkdir");
            let f = fs.create_file(ROOT_NODE_ID, b"f").expect("create f");
            for i in 0..60 {
                let name = format!("n_{i:02}");
                fs.link(f, d, name.as_bytes()).expect("link");
            }
            let dn = fs.read_node(d).expect("dir");
            let exts = fs.load_node_extents(&dn).expect("exts");
            let lba1 = crate::ops_dir::extent_lba_at(&exts, 1).expect("lba1");
            (d, lba1)
        };
        // Overwrite slot 0 of block 1 with "n_00" (already in block 0 slot 0).
        let slot0 = DirentBlock::read_slot(&dev.blocks[lba1 as usize], 0);
        assert!(DirentBlock::write_slot(
            &mut dev.blocks[lba1 as usize],
            0,
            slot0.node_id,
            b"n_00"
        ));
        update_block_crc(&mut dev, lba1);

        let mut fs = Fs::open(&mut dev).expect("open");
        assert!(matches!(fs.readdir(dir_id, 0, 128, |_| {}), Err(FsError::Corrupt)));
        let rep = fs.fsck(false).expect("fsck dup");
        assert!(rep.bad_extents >= 1, "fsck must flag cross-block duplicate name");
    }

    // 2. Overlapping inline extents on a directory node.
    {
        let (mut dev, layout, dir_id, dir_lba, _fid) = make_base_dir_volume();
        let mut dn = Fs::open(&mut dev).expect("open").read_node(dir_id).expect("dir");
        dn.extent_count = 2;
        dn.extents[1] = Extent {
            block: dir_lba,
            blocks: 1,
        };
        write_raw_node_with_crc(&mut dev, &layout, dir_id, &dn);

        let mut fs = Fs::open(&mut dev).expect("open");
        assert!(matches!(fs.read_node(dir_id), Err(FsError::Corrupt)));
        let rep = fs.fsck(false).expect("fsck overlapping dir extents");
        assert!(rep.bad_extents > 0);
        assert!(rep.leaked_blocks > 0);
    }

    // 3. Self-referencing directory indirect_extent_block (aliases inline extent[0]).
    {
        let mut dev = VecBlockDev::new(256);
        crate::mkfs::format(&mut dev).expect("mkfs");
        let (layout, dir_id, ib_lba) = {
            let mut fs = Fs::open(&mut dev).expect("open");
            let d = fs.create_dir(ROOT_NODE_ID, b"selfref").expect("mkdir");
            let f = fs.create_file(ROOT_NODE_ID, b"f").expect("create f");
            let blk = fs.create_file(ROOT_NODE_ID, b"blk").expect("create blk");
            let mut boff = 0u32;
            fs.write_at(blk, boff, &[0xCCu8; 2 * BLOCK_SIZE]).expect("seed");
            boff += 2 * BLOCK_SIZE as u32;
            let mut prev = 1u32;
            for i in 0..(8 * DIRENT_SLOTS_PER_BLOCK + 2) {
                let name = format!("s_{i:04}");
                fs.link(f, d, name.as_bytes()).expect("link");
                let dn = fs.read_node(d).expect("dir");
                let cur = fs.node_total_blocks(&dn).expect("blks");
                if cur > prev {
                    prev = cur;
                    fs.write_at(blk, boff, &[0xCDu8; BLOCK_SIZE]).expect("blocker");
                    boff += BLOCK_SIZE as u32;
                }
            }
            let dn = fs.read_node(d).expect("dir");
            assert_ne!(dn.indirect_extent_block, 0);
            (*fs.layout(), d, dn.indirect_extent_block)
        };
        // Point indirect entry 0 at `ib_lba` itself (self-reference!).
        assert!(IndirectExtentBlock::encode_into(
            &[Extent {
                block: ib_lba,
                blocks: 1
            }],
            &mut dev.blocks[ib_lba as usize]
        ));
        update_block_crc(&mut dev, ib_lba);

        let mut fs = Fs::open(&mut dev).expect("open");
        assert!(matches!(fs.readdir(dir_id, 0, 16, |_| {}), Err(FsError::Corrupt)));
        let rep = fs.fsck(false).expect("fsck self-ref dir indirect");
        assert!(rep.bad_extents > 0);
        assert!(rep.leaked_blocks > 0);

        // Also confirm indirect_extent_block on a SYMLINK is still rejected.
        let sym_id = fs.create_symlink(ROOT_NODE_ID, b"sym", b"/f").expect("symlink");
        let mut snode = fs.read_node(sym_id).expect("read sym");
        snode.indirect_extent_block = ib_lba;
        write_raw_node_with_crc(&mut dev, &layout, sym_id, &snode);
        let fs2 = Fs::open(&mut dev).expect("open");
        assert!(matches!(fs2.read_node(sym_id), Err(FsError::Corrupt)));
    }
}

#[test]
fn rename_rejects_preexisting_parent_cycle_with_corrupt() {
    let mut dev = VecBlockDev::new(128);
    crate::mkfs::format(&mut dev).expect("mkfs");
    let (layout, a_id, b_id) = {
        let mut fs = Fs::open(&mut dev).expect("open");
        let a = fs.create_dir(ROOT_NODE_ID, b"cyc_a").expect("mkdir cyc_a");
        let b = fs.create_dir(ROOT_NODE_ID, b"cyc_b").expect("mkdir cyc_b");
        let _src = fs.create_dir(ROOT_NODE_ID, b"mover").expect("mkdir mover");
        (*fs.layout(), a, b)
    };
    // Craft a pre-existing parent_id 2-cycle: cyc_a <-> cyc_b (never reaching root).
    let mut node_a = Fs::open(&mut dev).expect("open").read_node(a_id).expect("a");
    let mut node_b = Fs::open(&mut dev).expect("open").read_node(b_id).expect("b");
    node_a.parent_id = b_id;
    node_b.parent_id = a_id;
    write_raw_node_with_crc(&mut dev, &layout, a_id, &node_a);
    write_raw_node_with_crc(&mut dev, &layout, b_id, &node_b);

    let mut fs = Fs::open(&mut dev).expect("open cyclic");
    assert!(matches!(
        fs.rename(ROOT_NODE_ID, b"mover", a_id, b"moved"),
        Err(FsError::Corrupt)
    ));
}

#[test]
fn ddir_format_constants_match_contract() {
    assert_eq!(DIRENT_BLOCK_MAGIC, u32::from_le_bytes(*b"DDIR"));
    assert_eq!(DIRENT_BLOCK_HEADER_BYTES, 16);
    assert_eq!(DIRENT_SLOT_BYTES, 72);
    assert_eq!(DIRENT_SLOTS_PER_BLOCK, 56);
    assert_eq!(DIR_MAX_CHILDREN, (MAX_TOTAL_EXTENTS as u32) * 56);
    assert_eq!(DIR_MAX_CHILDREN, 29_008);
    assert_eq!(MAX_INLINE_EXTENTS, 8);
    assert_eq!(NODE_KIND_SYMLINK, 3);
}

/// `prefix` followed by the four bytes that give the whole name the CRC32
/// `want`: run the register backwards through one step per byte.
fn name_with_crc32(prefix: &[u8], want: u32) -> Vec<u8> {
    let step = |mut c: u32| {
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
        }
        c
    };
    let unstep = |mut c: u32| {
        for _ in 0..8 {
            c = if c >> 31 != 0 {
                ((c ^ 0xEDB8_8320) << 1) | 1
            } else {
                c << 1
            };
        }
        c
    };
    let mut reg = 0xFFFF_FFFFu32;
    for &b in prefix {
        reg = (reg >> 8) ^ step((reg ^ b as u32) & 0xFF);
    }
    // Four bytes shift the whole register out, so they are the XOR of the
    // register now and the register that ends in `want` after four zeros.
    let mut back = want ^ 0xFFFF_FFFF;
    for _ in 0..4 {
        back = unstep(back);
    }
    let mut name = prefix.to_vec();
    name.extend_from_slice(&(reg ^ back).to_le_bytes());
    name
}

/// Lay `names` out as `DDIR` blocks and count the duplicates. Returns the
/// result and the number of blocks read.
fn count_dups(names: &[Vec<u8>]) -> (Result<u32, FsError>, usize) {
    let mut blocks = vec![[0u8; BLOCK_SIZE]; names.len().div_ceil(DIRENT_SLOTS_PER_BLOCK)];
    let mut keys = Vec::new();
    for (i, name) in names.iter().enumerate() {
        let (blk, slot) = (i / DIRENT_SLOTS_PER_BLOCK, i % DIRENT_SLOTS_PER_BLOCK);
        assert!(DirentBlock::write_slot(&mut blocks[blk], slot, 1, name));
        keys.push(DirentDupKey {
            hash: crc32(name),
            blk_idx: blk as u16,
            slot_idx: slot as u8,
            name_len: name.len() as u8,
        });
    }
    let mut reads = 0usize;
    let res = count_duplicate_dirent_names(&mut keys, |b, dst| {
        reads += 1;
        dst.copy_from_slice(&blocks[b as usize]);
        Ok(())
    });
    (res, reads)
}

/// `n` distinct valid 32-byte names with one CRC32.
fn colliding_names(n: usize) -> Vec<Vec<u8>> {
    (0u32..)
        .map(|i| name_with_crc32(format!("collision-{i:018}").as_bytes(), 0x1234_5678))
        .filter(|name| is_valid_dirent_name(name))
        .take(n)
        .collect()
}

#[test]
fn duplicate_check_reads_stay_linear_when_all_names_share_one_crc32() {
    let names = colliding_names(2000);
    assert!(names.iter().all(|n| n.len() == 32 && crc32(n) == 0x1234_5678));
    let (res, reads) = count_dups(&names);
    // Distinct names, so the directory is valid and must stay readable.
    assert!(matches!(res, Ok(0)));
    assert!(
        reads <= 4 * names.len(),
        "{reads} block reads for {} names",
        names.len()
    );
}

#[test]
fn duplicate_check_is_exact_when_crc32_collides() {
    let mut names = colliding_names(200);
    let pair = vec![names[0].clone(), names[199].clone()];
    assert!(matches!(count_dups(&pair).0, Ok(0)));

    // One name three times, far apart: two of them are duplicates.
    names[60] = names[3].clone();
    names[180] = names[3].clone();
    assert!(matches!(count_dups(&names).0, Ok(2)));

    // Equal names without any other collision, in one block and in two.
    let mut plain: Vec<Vec<u8>> = (0..120).map(|i| format!("file-{i}").into_bytes()).collect();
    assert!(matches!(count_dups(&plain).0, Ok(0)));
    plain[1] = plain[0].clone();
    plain[119] = plain[50].clone();
    assert!(matches!(count_dups(&plain).0, Ok(2)));
}

/// Device that counts block reads.
struct CountingDev {
    inner: VecBlockDev,
    reads: alloc::rc::Rc<core::cell::Cell<usize>>,
}

impl BlockDevice for CountingDev {
    fn block_count(&self) -> u32 {
        self.inner.block_count()
    }

    fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }

    fn read_block(&self, lba: u32, dst: &mut [u8]) -> BlockResult<()> {
        self.reads.set(self.reads.get() + 1);
        self.inner.read_block(lba, dst)
    }

    fn write_block(&mut self, lba: u32, src: &[u8]) -> BlockResult<()> {
        self.inner.write_block(lba, src)
    }
}

/// One listing call reads the directory once and each node-table block a few
/// times at most, however many entries share a node and in whatever order the
/// nodes come. It must not cost one read per entry.
#[test]
fn readdir_reads_directory_blocks_not_one_node_block_per_entry() {
    let reads = alloc::rc::Rc::new(core::cell::Cell::new(0usize));
    let mut dev = CountingDev {
        inner: VecBlockDev::new(512),
        reads: reads.clone(),
    };
    crate::mkfs::format(&mut dev).expect("mkfs");
    let mut fs = Fs::open(&mut dev).expect("open");
    let dir_id = fs.create_dir(ROOT_NODE_ID, b"many").expect("mkdir");
    // Files spread over the whole node table, linked in turn, so that
    // neighbouring entries never share a node-table block.
    let files: Vec<u32> = (0..48)
        .map(|i| {
            let name = format!("file{i}");
            fs.create_file(ROOT_NODE_ID, name.as_bytes()).expect("create")
        })
        .collect();
    const ENTRIES: usize = 1100;
    for i in 0..ENTRIES {
        let name = format!("link_{i:05}");
        fs.link(files[(i * 17) % files.len()], dir_id, name.as_bytes())
            .expect("link");
    }
    let dir_node = fs.read_node(dir_id).expect("read dir");
    let dir_blocks = fs.node_total_blocks(&dir_node).expect("dir blocks") as usize;
    assert_eq!(dir_blocks, ENTRIES.div_ceil(DIRENT_SLOTS_PER_BLOCK));

    for page in [1usize, 16, 1024] {
        reads.set(0);
        let mut got = 0usize;
        fs.readdir(dir_id, 0, page, |_| got += 1).expect("readdir");
        assert_eq!(got, page.min(ENTRIES));
        let used = reads.get();
        assert!(
            used <= 4 * dir_blocks + 2 * NODE_COUNT as usize,
            "{used} block reads for a page of {page} from {dir_blocks} directory blocks"
        );
    }

    // The listing itself is unchanged.
    let listed = collect_readdir_names(&fs, dir_id, 1024);
    assert_eq!(listed.len(), ENTRIES);
    for (i, (name, id)) in listed.iter().enumerate() {
        assert_eq!(name, &format!("link_{i:05}"));
        assert_eq!(*id, files[(i * 17) % files.len()]);
    }
}
