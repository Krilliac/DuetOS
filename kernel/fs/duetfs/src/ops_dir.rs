// DuetFS — directory helpers shared by ops.rs.
//
// Directory storage: one child-id-array block per directory
// (allocated at create time), capped at 1024 children. When an
// active snapshot pins a directory's block, `dir_add_child` and
// `dir_remove_child` Copy-on-Write the directory block into a fresh
// unpinned LBA and commit atomically through the journal so
// `snapshot::restore` always sees intact pre-snapshot directory
// contents and CRCs.

use crate::block_dev::BlockDevice;
use crate::crc32::crc32;
use crate::format::{Extent, Node, BLOCK_SIZE, DIR_MAX_CHILDREN, NODE_KIND_DIR, NODE_KIND_UNUSED};
use crate::fs::{Fs, FsError, FsResult};
use crate::ops::Resolved;

impl<'d, D: BlockDevice + ?Sized> Fs<'d, D> {
    pub(crate) fn dir_block(&self, dir: &Node) -> FsResult<u32> {
        if dir.extent_count == 0 || dir.extents[0].blocks == 0 {
            return Err(FsError::Corrupt);
        }
        Ok(dir.extents[0].block)
    }

    /// Persist a modified directory child-id block alongside its updated
    /// directory node. Uses journaled Copy-on-Write whenever the directory's
    /// current block is pinned by an active snapshot so snapshot restore
    /// never encounters a mutated block or CRC mismatch.
    fn commit_dir_block_and_node(&mut self, dir_id: u32, dir: &mut Node, block: &[u8; BLOCK_SIZE]) -> FsResult<()> {
        let old_lba = self.dir_block(dir)?;
        if self.is_block_pinned_by_snapshot(old_lba)? {
            self.sync()?;
            let new_lba = {
                let pinned_buf = self.read_pinned_bitmap_opt()?;
                self.bitmap
                    .alloc_run_with_pinned(1, pinned_buf.as_ref())
                    .ok_or(FsError::NoSpaceData)?
            };
            if self.dev.write_block(new_lba, block).is_err() {
                self.bitmap.free_run(new_lba, 1);
                self.bitmap.mark_clean();
                return Err(FsError::Io);
            }
            self.crc_table.set(new_lba, crc32(block));
            self.bitmap.mark_free(old_lba);
            dir.extents[0].block = new_lba;
            self.commit_node_and_bitmap(dir_id, dir)
        } else {
            self.write_data_block(old_lba, block)?;
            self.write_node(dir_id, dir)
        }
    }

    pub(crate) fn find_in_dir(&self, dir: &Node, name: &[u8]) -> FsResult<Resolved> {
        if dir.kind != NODE_KIND_DIR || dir.child_count == 0 {
            return Err(FsError::NotFound);
        }
        let lba = self.dir_block(dir)?;
        let mut block = [0u8; BLOCK_SIZE];
        self.read_data_block(lba, &mut block)?;
        for i in 0..dir.child_count {
            let off = (i as usize) * 4;
            let id = u32::from_le_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
            let child = self.read_node(id)?;
            if child.kind != NODE_KIND_UNUSED && child.name_bytes() == name {
                return Ok(Resolved {
                    node_id: id,
                    node: child,
                });
            }
        }
        Err(FsError::NotFound)
    }

    pub(crate) fn dir_add_child(&mut self, dir_id: u32, child_id: u32) -> FsResult<()> {
        let mut dir = self.read_node(dir_id)?;
        if dir.kind != NODE_KIND_DIR {
            return Err(FsError::NotADir);
        }
        if dir.child_count >= DIR_MAX_CHILDREN {
            return Err(FsError::NoSpaceData);
        }
        let lba = self.dir_block(&dir)?;
        let mut block = [0u8; BLOCK_SIZE];
        self.read_data_block(lba, &mut block)?;
        let off = (dir.child_count as usize) * 4;
        block[off..off + 4].copy_from_slice(&child_id.to_le_bytes());
        dir.child_count += 1;
        dir.size_bytes = dir.child_count * 4;
        self.commit_dir_block_and_node(dir_id, &mut dir, &block)
    }

    pub(crate) fn dir_remove_child(&mut self, dir_id: u32, child_id: u32) -> FsResult<()> {
        let mut dir = self.read_node(dir_id)?;
        let lba = self.dir_block(&dir)?;
        let mut block = [0u8; BLOCK_SIZE];
        self.read_data_block(lba, &mut block)?;
        let mut found_at: Option<usize> = None;
        for i in 0..dir.child_count {
            let off = (i as usize) * 4;
            let id = u32::from_le_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
            if id == child_id {
                found_at = Some(i as usize);
                break;
            }
        }
        let idx = found_at.ok_or(FsError::NotFound)?;
        let last = (dir.child_count - 1) as usize;
        if idx != last {
            let last_off = last * 4;
            let last_bytes = [
                block[last_off],
                block[last_off + 1],
                block[last_off + 2],
                block[last_off + 3],
            ];
            let dst_off = idx * 4;
            block[dst_off..dst_off + 4].copy_from_slice(&last_bytes);
        }
        dir.child_count -= 1;
        dir.size_bytes = dir.child_count * 4;
        self.commit_dir_block_and_node(dir_id, &mut dir, &block)
    }

    pub(crate) fn create_child(&mut self, parent_id: u32, name: &[u8], kind: u32) -> FsResult<u32> {
        if self.dev.is_read_only() {
            return Err(FsError::ReadOnly);
        }
        self.validate_name(name)?;
        let parent = self.read_node(parent_id)?;
        if parent.kind != NODE_KIND_DIR {
            return Err(FsError::NotADir);
        }
        if self.find_in_dir(&parent, name).is_ok() {
            return Err(FsError::NameExists);
        }
        let new_id = self.alloc_node()?;
        let mut node = Node::unused();
        node.kind = kind;
        node.parent_id = parent_id;
        node.link_count = 1;
        node.set_name(name);
        // Allocate one block of headroom — files (write_at grows
        // as needed), dirs (cap at DIR_MAX_CHILDREN), symlinks
        // (target stored in this block).
        let lba = self.alloc_run(1)?;
        node.extents[0] = Extent { block: lba, blocks: 1 };
        node.extent_count = 1;
        self.write_node(new_id, &node)?;
        if let Err(e) = self.dir_add_child(parent_id, new_id) {
            let _ = self.free_run(lba, 1);
            let _ = self.write_node(new_id, &Node::unused());
            return Err(e);
        }
        Ok(new_id)
    }
}
