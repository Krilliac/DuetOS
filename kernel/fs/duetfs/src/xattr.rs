// xattr — v8. Per-node extended-attribute store.
//
// Storage shape: one optional 4 KiB xattr block per node. The block
// holds a stream of records:
//
//   record := name_len: u16-le, value_len: u16-le,
//             name_bytes (name_len), value_bytes (value_len)
//
// Terminator: a record with name_len == 0. The FFI rejects empty
// names so the terminator can never collide with a real entry.
//
// `xattr_extent.blocks == 0` on the Node means "no xattrs" — the
// first set call allocates one block, every subsequent set / remove
// rewrites the block in place. Unsetting the last xattr frees the
// block.
//
// One block of total xattr storage gives ~4080 bytes after the
// header overhead, plenty for typical (system.posix_acl_access,
// security.selinux, user.tag) sets. Multi-block xattr lands in a
// follow-up once a real workload stresses this path.

use crate::block_dev::{BlockBuf, BlockDevice};
use crate::format::{Extent, BLOCK_SIZE, XATTR_NAME_MAX, XATTR_VALUE_MAX};
use crate::fs::{Fs, FsError, FsResult};

/// Look up `name` in the xattr block of node `node_id`. On hit
/// writes up to `dst.len()` bytes of the value to `dst` and the
/// full value length to `*out_len`. On miss returns
/// FsError::NotFound. `dst` may be shorter than the value — callers
/// detect this by `*out_len > dst.len()` and re-call with a bigger
/// buffer.
impl<'d, D: BlockDevice + ?Sized> Fs<'d, D> {
    pub fn xattr_get(&self, node_id: u32, name: &[u8], dst: &mut [u8]) -> FsResult<usize> {
        if name.is_empty() || name.len() > XATTR_NAME_MAX || name.contains(&0) {
            return Err(FsError::Invalid);
        }
        let node = self.read_node(node_id)?;
        if node.xattr_extent.blocks == 0 {
            return Err(FsError::NotFound);
        }
        let lba = node.xattr_extent.block;
        let mut block = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
        self.read_data_block(lba, &mut *block)?;
        match find_record(&block, name) {
            Some((value_off, value_len)) => {
                let take = dst.len().min(value_len);
                dst[..take].copy_from_slice(&block[value_off..value_off + take]);
                Ok(value_len)
            }
            None => Err(FsError::NotFound),
        }
    }

    /// List xattr names. Writes a stream of NUL-separated names to
    /// `dst`. Returns the total byte count actually needed (which
    /// may exceed `dst.len()` — caller re-calls with a bigger
    /// buffer). Names without xattrs return 0.
    pub fn xattr_list(&self, node_id: u32, dst: &mut [u8]) -> FsResult<usize> {
        let node = self.read_node(node_id)?;
        if node.xattr_extent.blocks == 0 {
            return Ok(0);
        }
        let lba = node.xattr_extent.block;
        let mut block = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
        self.read_data_block(lba, &mut *block)?;
        let mut needed: usize = 0;
        let mut written: usize = 0;
        for_each_record(&block, |name_off, name_len, _value_off, _value_len| {
            if needed + name_len < dst.len() {
                dst[written..written + name_len].copy_from_slice(&block[name_off..name_off + name_len]);
                dst[written + name_len] = 0;
                written += name_len + 1;
            }
            needed += name_len + 1;
        });
        Ok(needed)
    }

    /// Set / replace `name`'s value. Allocates the xattr block on
    /// first set; rewrites in place on subsequent calls. Returns
    /// FsError::NoSpaceData if the resulting block would exceed
    /// BLOCK_SIZE.
    pub fn xattr_set(&mut self, node_id: u32, name: &[u8], value: &[u8]) -> FsResult<()> {
        if self.dev.is_read_only() {
            return Err(FsError::ReadOnly);
        }
        if name.is_empty() || name.len() > XATTR_NAME_MAX || name.contains(&0) {
            return Err(FsError::Invalid);
        }
        if value.len() > XATTR_VALUE_MAX {
            return Err(FsError::Invalid);
        }
        let mut node = self.read_node(node_id)?;
        let mut block = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
        let mut new_block = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
        if node.xattr_extent.blocks != 0 {
            self.read_data_block(node.xattr_extent.block, &mut *block)?;
        }
        // Strip the existing entry (if any) and encode the new record before
        // allocating any new block so OOM or NoSpaceData never leaks an extent.
        if !rewrite_with_set(&block, name, value, &mut new_block) {
            return Err(FsError::NoSpaceData);
        }
        let allocated_new = node.xattr_extent.blocks == 0;
        if allocated_new {
            let lba = self.alloc_run(1)?;
            node.xattr_extent = Extent { block: lba, blocks: 1 };
        }
        if let Err(e) = self.write_data_block(node.xattr_extent.block, &*new_block) {
            if allocated_new {
                let _ = self.free_run(node.xattr_extent.block, 1);
            }
            return Err(e);
        }
        if let Err(e) = self.write_node(node_id, &node) {
            if allocated_new {
                let _ = self.free_run(node.xattr_extent.block, 1);
            }
            return Err(e);
        }
        Ok(())
    }

    /// Remove `name`'s entry. If the block becomes empty, frees it
    /// and clears `node.xattr_extent`. FsError::NotFound when the
    /// name isn't present.
    pub fn xattr_remove(&mut self, node_id: u32, name: &[u8]) -> FsResult<()> {
        if self.dev.is_read_only() {
            return Err(FsError::ReadOnly);
        }
        if name.is_empty() || name.len() > XATTR_NAME_MAX || name.contains(&0) {
            return Err(FsError::Invalid);
        }
        let mut node = self.read_node(node_id)?;
        if node.xattr_extent.blocks == 0 {
            return Err(FsError::NotFound);
        }
        let lba = node.xattr_extent.block;
        let mut block = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
        self.read_data_block(lba, &mut *block)?;
        let mut new_block = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
        if !rewrite_with_remove(&block, name, &mut new_block) {
            return Err(FsError::NotFound);
        }
        // Detect "block now empty" — a fresh block holds only the
        // 4-byte zero terminator.
        let now_empty = new_block[0] == 0 && new_block[1] == 0 && new_block[2] == 0 && new_block[3] == 0;
        if now_empty {
            self.free_run(lba, 1)?;
            node.xattr_extent = Extent { block: 0, blocks: 0 };
        } else {
            self.write_data_block(lba, &*new_block)?;
        }
        self.write_node(node_id, &node)?;
        Ok(())
    }
}

/// Walk the xattr block. Calls `cb(name_off, name_len, value_off,
/// value_len)` for each entry. Terminator: name_len == 0.
fn for_each_record<F>(block: &[u8; BLOCK_SIZE], mut cb: F)
where
    F: FnMut(usize, usize, usize, usize),
{
    let mut off: usize = 0;
    while off + 4 <= BLOCK_SIZE {
        let name_len = u16::from_le_bytes([block[off], block[off + 1]]) as usize;
        if name_len == 0 {
            return;
        }
        let value_len = u16::from_le_bytes([block[off + 2], block[off + 3]]) as usize;
        if off + 4 + name_len + value_len > BLOCK_SIZE {
            return;
        }
        cb(off + 4, name_len, off + 4 + name_len, value_len);
        off += 4 + name_len + value_len;
    }
}

/// Find `name`'s record. Returns (value_off, value_len) on hit.
fn find_record(block: &[u8; BLOCK_SIZE], name: &[u8]) -> Option<(usize, usize)> {
    let mut hit: Option<(usize, usize)> = None;
    for_each_record(block, |name_off, name_len, value_off, value_len| {
        if hit.is_none() && name_len == name.len() && &block[name_off..name_off + name_len] == name {
            hit = Some((value_off, value_len));
        }
    });
    hit
}

/// Rebuild the block with `name → value` set (replacing or appending).
/// Returns false if the resulting record stream wouldn't fit (never silently
/// evicts existing xattrs).
fn rewrite_with_set(block: &[u8; BLOCK_SIZE], name: &[u8], value: &[u8], out: &mut [u8; BLOCK_SIZE]) -> bool {
    let Some(new_record_size) = 4usize.checked_add(name.len()).and_then(|n| n.checked_add(value.len())) else {
        return false;
    };
    let Some(reserved_tail) = new_record_size.checked_add(4) else {
        return false;
    };
    if reserved_tail > BLOCK_SIZE {
        return false;
    }
    let existing_budget = BLOCK_SIZE - reserved_tail;
    out.fill(0);
    let mut cursor: usize = 0;
    let mut overflow = false;
    // Copy existing records, skipping any whose name matches.
    for_each_record(block, |name_off, name_len, value_off, value_len| {
        if overflow {
            return;
        }
        if name_len == name.len() && &block[name_off..name_off + name_len] == name {
            return; // dropped; will be replaced
        }
        let need = 4 + name_len + value_len;
        if cursor.checked_add(need).is_none_or(|end| end > existing_budget) {
            overflow = true;
            return;
        }
        out[cursor..cursor + 2].copy_from_slice(&(name_len as u16).to_le_bytes());
        out[cursor + 2..cursor + 4].copy_from_slice(&(value_len as u16).to_le_bytes());
        out[cursor + 4..cursor + 4 + name_len].copy_from_slice(&block[name_off..name_off + name_len]);
        out[cursor + 4 + name_len..cursor + 4 + name_len + value_len]
            .copy_from_slice(&block[value_off..value_off + value_len]);
        cursor += need;
    });
    if overflow || cursor + new_record_size + 4 > BLOCK_SIZE {
        return false;
    }
    out[cursor..cursor + 2].copy_from_slice(&(name.len() as u16).to_le_bytes());
    out[cursor + 2..cursor + 4].copy_from_slice(&(value.len() as u16).to_le_bytes());
    out[cursor + 4..cursor + 4 + name.len()].copy_from_slice(name);
    out[cursor + 4 + name.len()..cursor + new_record_size].copy_from_slice(value);
    cursor += new_record_size;
    // Zero terminator (already zeroed but explicit for clarity).
    out[cursor] = 0;
    out[cursor + 1] = 0;
    out[cursor + 2] = 0;
    out[cursor + 3] = 0;
    true
}

/// Rebuild the block with `name`'s record removed into `out`. Returns `true`
/// if `name` was found.
fn rewrite_with_remove(block: &[u8; BLOCK_SIZE], name: &[u8], out: &mut [u8; BLOCK_SIZE]) -> bool {
    out.fill(0);
    let mut cursor: usize = 0;
    let mut found = false;
    for_each_record(block, |name_off, name_len, value_off, value_len| {
        if name_len == name.len() && &block[name_off..name_off + name_len] == name {
            found = true;
            return;
        }
        let need = 4 + name_len + value_len;
        if cursor + need + 4 <= BLOCK_SIZE {
            out[cursor..cursor + 2].copy_from_slice(&(name_len as u16).to_le_bytes());
            out[cursor + 2..cursor + 4].copy_from_slice(&(value_len as u16).to_le_bytes());
            out[cursor + 4..cursor + 4 + name_len].copy_from_slice(&block[name_off..name_off + name_len]);
            out[cursor + 4 + name_len..cursor + 4 + name_len + value_len]
                .copy_from_slice(&block[value_off..value_off + value_len]);
            cursor += need;
        }
    });
    found
}
