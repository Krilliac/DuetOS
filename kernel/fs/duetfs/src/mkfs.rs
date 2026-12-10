// DuetFS mkfs — format a fresh image (v9).
//
// Writes a v9 superblock + bitmap + CRC table + zeroed node table,
// journal, and snapshot slot, then creates the root directory
// (node 0) with one inline extent. Initializes the CRC table to cover
// every metadata + data block.
//
// The image spans min(device blocks, MAX_TOTAL_BLOCKS): the single
// bitmap block caps a volume at 128 MiB, and the CRC table / every
// region after it is sized for that span by `DiskLayout`. Devices
// <= 4 MiB get the historical single-CRC-block layout bit for bit.

use crate::alloc_bitmap::BitmapAllocator;
use crate::block_dev::{BlockBuf, BlockDevice};
use crate::crc32::crc32;
use crate::crc_table::CrcTable;
use crate::format::{
    DirentBlock, DiskLayout, Extent, Node, Superblock, BITMAP_LBA, BLOCK_SIZE, MAGIC, MAX_TOTAL_BLOCKS,
    NODES_PER_BLOCK, NODE_COUNT, NODE_KIND_DIR, NODE_SIZE, ROOT_NODE_ID, SUPERBLOCK_LBA, VERSION,
};
use crate::fs::{compute_sb_crc, crc_table_err, FsError, FsResult};

pub fn format<D: BlockDevice + ?Sized>(dev: &mut D) -> FsResult<()> {
    let total_blocks = dev.block_count().min(MAX_TOTAL_BLOCKS);
    let Some(layout) = DiskLayout::for_total_blocks(total_blocks) else {
        return Err(FsError::NoSpaceData);
    };
    if dev.is_read_only() {
        return Err(FsError::ReadOnly);
    }
    // Allocate the (heap) CRC table before touching the device so an
    // OOM fails cleanly instead of leaving a half-formatted image.
    let mut crc_table = CrcTable::fresh(layout.crc_table_blocks).map_err(crc_table_err)?;

    // 1. Bitmap: mark every metadata region + root-dir extent as used.
    let mut bitmap = BitmapAllocator::fresh(total_blocks).map_err(|_| FsError::Io)?;
    bitmap.mark_used(SUPERBLOCK_LBA);
    bitmap.mark_used(BITMAP_LBA);
    for i in 0..layout.crc_table_blocks {
        bitmap.mark_used(layout.crc_table_lba + i);
    }
    for i in 0..layout.node_table_blocks {
        bitmap.mark_used(layout.node_table_lba + i);
    }
    for i in 0..layout.journal_blocks {
        bitmap.mark_used(layout.journal_lba + i);
    }
    for i in 0..layout.snapshot_blocks {
        bitmap.mark_used(layout.snapshot_lba + i);
    }
    let root_extent = layout.data_lba;
    bitmap.mark_used(root_extent);

    // 2. Zero the node table + journal + root dir's child-id block.
    //    Journal block 0 starts as an EMPTY descriptor (all zeros —
    //    the EMPTY state is value 0 and the magic check happens
    //    before state, so a fully-zeroed descriptor is treated as a
    //    no-op by replay).
    let zero = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
    for i in 0..layout.node_table_blocks {
        dev.write_block(layout.node_table_lba + i, &*zero)
            .map_err(|_| FsError::Io)?;
    }
    for i in 0..layout.journal_blocks {
        dev.write_block(layout.journal_lba + i, &*zero)
            .map_err(|_| FsError::Io)?;
    }
    for i in 0..layout.snapshot_blocks {
        dev.write_block(layout.snapshot_lba + i, &*zero)
            .map_err(|_| FsError::Io)?;
    }
    let mut buf = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
    DirentBlock::init_empty(&mut buf);
    dev.write_block(root_extent, &*buf).map_err(|_| FsError::Io)?;
    let root_dir_crc = crc32(&*buf);

    // 3. Write the root node — one extent, no children, link_count=1
    //    (a directory's "link" is its self-reference).
    let mut root = Node::unused();
    root.kind = NODE_KIND_DIR;
    root.extents[0] = Extent {
        block: root_extent,
        blocks: 1,
    };
    root.extent_count = 1;
    root.parent_id = ROOT_NODE_ID;
    root.link_count = 1;
    write_node_to_table(dev, &layout, ROOT_NODE_ID, &root)?;

    // 4. Flush bitmap.
    bitmap.flush(dev).map_err(|_| FsError::Io)?;

    // 5. Build the CRC table covering every metadata + data block.
    //    Read each block back and CRC it; the CRC table's own entries
    //    stay 0 (sentinel — fsck flags non-zero as suspicious).
    // SB will be CRC'd after we write it, below.
    dev.read_block(BITMAP_LBA, &mut *buf).map_err(|_| FsError::Io)?;
    crc_table.set(BITMAP_LBA, crc32(&*buf));
    for i in 0..layout.crc_table_blocks {
        crc_table.set(layout.crc_table_lba + i, 0);
    }
    for i in 0..layout.node_table_blocks {
        dev.read_block(layout.node_table_lba + i, &mut *buf)
            .map_err(|_| FsError::Io)?;
        crc_table.set(layout.node_table_lba + i, crc32(&*buf));
    }
    let zero_crc = crc32(&*zero);
    for i in 0..layout.journal_blocks {
        crc_table.set(layout.journal_lba + i, zero_crc);
    }
    for i in 0..layout.snapshot_blocks {
        crc_table.set(layout.snapshot_lba + i, zero_crc);
    }
    crc_table.set(root_extent, root_dir_crc);

    // 6. Build superblock with CRC.
    let mut sb = Superblock {
        magic: MAGIC,
        version: VERSION,
        block_size: BLOCK_SIZE as u32,
        total_blocks,
        node_count: NODE_COUNT,
        root_node: ROOT_NODE_ID,
        bitmap_lba: BITMAP_LBA,
        crc_table_lba: layout.crc_table_lba,
        crc_table_blocks: layout.crc_table_blocks,
        node_table_lba: layout.node_table_lba,
        node_table_blocks: layout.node_table_blocks,
        data_lba: layout.data_lba,
        free_blocks: bitmap.free_count(),
        sb_crc32: 0,
        journal_lba: layout.journal_lba,
        journal_blocks: layout.journal_blocks,
        // v6 — unencrypted by default. mkfs_encrypted populates
        // these via a wrapper around `format` that re-CRCs the SB.
        encrypted: crate::format::ENCRYPTED_NO,
        kdf_m_cost_kib: 0,
        kdf_t_cost: 0,
        kdf_p_cost: 0,
        kdf_salt: [0; crate::format::SALT_BYTES],
        // v7 — snapshot slot present at snapshot_lba but empty.
        snapshot_lba: layout.snapshot_lba,
        snapshot_blocks: layout.snapshot_blocks,
        snapshot_present: crate::format::SNAPSHOT_PRESENT_NO,
        snapshot_reserved: 0,
        snapshot_timestamp_ns: 0,
        // v9 — DuetOS-ownership GUID verified on every open / probe.
        owner_guid: crate::format::DUETOS_OWNER_GUID,
    };
    sb.sb_crc32 = compute_sb_crc(&sb);
    debug_assert!(layout.matches_superblock(&sb));

    // 7. CRC the SB block as it'll appear on disk + flush table.
    buf.fill(0);
    let raw = unsafe {
        core::slice::from_raw_parts(
            (&sb as *const Superblock) as *const u8,
            core::mem::size_of::<Superblock>(),
        )
    };
    buf[..raw.len()].copy_from_slice(raw);
    crc_table.set(SUPERBLOCK_LBA, crc32(&*buf));
    crc_table.flush(dev).map_err(|_| FsError::Io)?;

    // 8. Write the SB last so a half-finished mkfs leaves a clean
    //    rejection rather than a partly-mutated FS.
    dev.write_block(SUPERBLOCK_LBA, &*buf).map_err(|_| FsError::Io)?;
    Ok(())
}

fn write_node_to_table<D: BlockDevice + ?Sized>(
    dev: &mut D,
    layout: &DiskLayout,
    id: u32,
    node: &Node,
) -> FsResult<()> {
    let lba = layout.node_table_lba + id / (NODES_PER_BLOCK as u32);
    let off = (id as usize % NODES_PER_BLOCK) * NODE_SIZE;
    let mut block = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
    dev.read_block(lba, &mut *block).map_err(|_| FsError::Io)?;
    let raw = unsafe { core::slice::from_raw_parts((node as *const Node) as *const u8, NODE_SIZE) };
    block[off..off + NODE_SIZE].copy_from_slice(raw);
    dev.write_block(lba, &*block).map_err(|_| FsError::Io)
}

/// Rewrite the on-disk superblock from `sb`. Caller is responsible
/// for setting `sb.sb_crc32` to the correct CRC. Used by fsck after
/// repair.
pub(crate) fn rewrite_superblock<D: BlockDevice + ?Sized>(dev: &mut D, sb: &Superblock) -> FsResult<()> {
    let mut block = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
    let raw = unsafe {
        core::slice::from_raw_parts(
            (sb as *const Superblock) as *const u8,
            core::mem::size_of::<Superblock>(),
        )
    };
    block[..raw.len()].copy_from_slice(raw);
    dev.write_block(SUPERBLOCK_LBA, &*block).map_err(|_| FsError::Io)
}

/// Format an encrypted volume. Runs the standard `format`, then
/// rewrites the SB with the v6 encryption metadata. The caller
/// (typically the C++ kernel side) MUST already have a key derived
/// from `salt + (m, t, p)` and a Device whose read/write callbacks
/// AES-XTS-encrypt every LBA except SUPERBLOCK_LBA. mkfs writes
/// metadata blocks via that Device, so they land on the underlying
/// medium ciphertext-side; the SB stays plaintext (unencrypted) so
/// a future mounter can read the salt + cost params before it has
/// the key.
pub fn format_encrypted<D: BlockDevice + ?Sized>(
    dev: &mut D,
    salt: &[u8; crate::format::SALT_BYTES],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> FsResult<()> {
    format(dev)?;
    // Read the SB back to inherit the just-written values, swap in
    // the encryption metadata, re-CRC, and write again. The SB write
    // path stays unencrypted in the C++ wrapper, so this round-trip
    // doesn't garble itself.
    let mut block = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
    dev.read_block(SUPERBLOCK_LBA, &mut *block).map_err(|_| FsError::Io)?;
    let mut sb = unsafe { core::ptr::read_unaligned(block.as_ptr() as *const Superblock) };
    sb.encrypted = crate::format::ENCRYPTED_AES_XTS_256;
    sb.kdf_m_cost_kib = m_cost_kib;
    sb.kdf_t_cost = t_cost;
    sb.kdf_p_cost = p_cost;
    sb.kdf_salt = *salt;
    sb.sb_crc32 = 0;
    sb.sb_crc32 = compute_sb_crc(&sb);
    rewrite_superblock(dev, &sb)
}
