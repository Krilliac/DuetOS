// DuetFS snapshot — v7. Single-slot save / restore + CoW pinning.
//
// Layout (relative to the validated `DiskLayout::snapshot_lba`; with
// C = crc_table_blocks, C == 1 on every image <= 4 MiB):
//   +0                SB copy
//   +1                bitmap copy (used as the pin bitmap while
//                     SB.snapshot_present == 1)
//   +2 .. +2+C        CRC-table copy (one block per live CRC block)
//   +2+C .. +6+C      node-table copy
//
// State machine:
//   PRESENT_NO  — slot is dormant; the live FS allocates freely.
//   PRESENT_YES — slot holds a frozen copy. The live FS may still
//                 mutate, but `alloc_run` consults the snapshot
//                 bitmap and refuses to reuse any block the
//                 snapshot pins. Restore copies the slot back on
//                 top of the live metadata; create-then-restore is
//                 idempotent (no harm in restoring a never-mutated
//                 snapshot).
//
// The snapshot blocks are NOT covered by the live CRC table — fsck
// skips the range — because they're written exactly twice per
// snapshot lifecycle (once at create, once at restore) and their
// integrity is established by the SB copy's own sb_crc32 + a CRC
// over each metadata block stored in the live crc_table copy.
//
// Multi-snapshot timeline lands in a follow-up. v7 only has to
// prove the single-slot save / pin / restore round-trip works.

use crate::block_dev::{BlockBuf, BlockDevice};
use crate::crc32::crc32;
use crate::format::{
    DiskLayout, BITMAP_LBA, CRC_ENTRIES_PER_BLOCK, CRC_TABLE_LBA, JOURNAL_BLOCKS, MAX_CRC_TABLE_BLOCKS,
    MAX_TOTAL_BLOCKS, NODE_TABLE_BLOCKS, SNAPSHOT_BITMAP_OFFSET, SNAPSHOT_CRC_OFFSET, SNAPSHOT_SB_OFFSET,
    SUPERBLOCK_LBA,
};
use crate::fs::{FsError, FsResult};

/// Copy `count` blocks from `src..` to `dst..` through one heap-backed block.
fn copy_blocks<D: BlockDevice + ?Sized>(dev: &mut D, src: u32, dst: u32, count: u32) -> FsResult<()> {
    let mut buf = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
    for i in 0..count {
        dev.read_block(src + i, &mut *buf).map_err(|_| FsError::Io)?;
        dev.write_block(dst + i, &*buf).map_err(|_| FsError::Io)?;
    }
    Ok(())
}

/// Take a snapshot of the live metadata. Reads SB / bitmap /
/// crc_table / node_table blocks and writes them into the snapshot
/// slot. After this call the live SB has `snapshot_present == 1`.
pub fn create<D: BlockDevice + ?Sized>(dev: &mut D, ts_ns: u64) -> FsResult<()> {
    if dev.is_read_only() {
        return Err(FsError::ReadOnly);
    }
    // The live SB must be fully valid (identity, layout, CRC) before
    // its layout is trusted to place the slot.
    let (mut sb, layout) = crate::fs::read_validated_superblock(&*dev)?;
    let slot = layout.snapshot_lba;

    // 0. Replay any pending journal transaction so the snapshot captures a
    //    consistent post-replay metadata image.
    crate::journal::replay(dev, &layout)?;

    // 1. Copy each live metadata block into the corresponding
    //    snapshot slot. SB goes last so a partially-written
    //    snapshot doesn't claim PRESENT_YES.
    copy_blocks(dev, BITMAP_LBA, slot + SNAPSHOT_BITMAP_OFFSET, 1)?;
    copy_blocks(dev, CRC_TABLE_LBA, slot + SNAPSHOT_CRC_OFFSET, layout.crc_table_blocks)?;
    copy_blocks(
        dev,
        layout.node_table_lba,
        slot + layout.snapshot_node_table_offset(),
        NODE_TABLE_BLOCKS,
    )?;

    // 2. Swap in `snapshot_present = YES` + the timestamp, recompute
    //    the SB CRC, write the SB to BOTH the live slot AND the
    //    snapshot slot. The SB write is the commit barrier: after it,
    //    replay / mount sees a present snapshot.
    sb.snapshot_present = crate::format::SNAPSHOT_PRESENT_YES;
    sb.snapshot_timestamp_ns = ts_ns;
    sb.sb_crc32 = 0;
    sb.sb_crc32 = crate::fs::compute_sb_crc(&sb);
    let mut new_sb_block = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
    let raw = unsafe {
        core::slice::from_raw_parts(
            (&sb as *const crate::format::Superblock) as *const u8,
            core::mem::size_of::<crate::format::Superblock>(),
        )
    };
    new_sb_block[..raw.len()].copy_from_slice(raw);
    // Keep entry [SUPERBLOCK_LBA] in both the snapshot CRC table and live CRC
    // table block 0 aligned with the updated superblock block so fsck(false)
    // stays 0-mismatch both right after snapshot::create and after restore.
    let new_sb_block_crc = crc32(&*new_sb_block);
    let mut crc0 = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
    dev.read_block(CRC_TABLE_LBA, &mut *crc0).map_err(|_| FsError::Io)?;
    crc0[0..4].copy_from_slice(&new_sb_block_crc.to_le_bytes());
    dev.write_block(slot + SNAPSHOT_CRC_OFFSET, &*crc0)
        .map_err(|_| FsError::Io)?;
    // Flush snapshot payload blocks before writing snapshot SB commit marker.
    dev.flush().map_err(|_| FsError::Io)?;
    dev.write_block(slot + SNAPSHOT_SB_OFFSET, &*new_sb_block)
        .map_err(|_| FsError::Io)?;
    dev.flush().map_err(|_| FsError::Io)?;
    dev.write_block(CRC_TABLE_LBA, &*crc0).map_err(|_| FsError::Io)?;
    dev.flush().map_err(|_| FsError::Io)?;
    dev.write_block(SUPERBLOCK_LBA, &*new_sb_block)
        .map_err(|_| FsError::Io)?;
    dev.flush().map_err(|_| FsError::Io)?;
    Ok(())
}

/// Verify snapshot SB, bitmap, and every node-table block against the snapshot
/// slot's CRC-table block 0 before overwriting any live metadata.
fn verify_snapshot_slot_crcs<D: BlockDevice + ?Sized>(
    dev: &D,
    layout: &DiskLayout,
    snap_sb_block: &[u8; crate::format::BLOCK_SIZE],
) -> FsResult<()> {
    let slot = layout.snapshot_lba;
    let mut crc0 = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
    dev.read_block(slot + SNAPSHOT_CRC_OFFSET, &mut *crc0)
        .map_err(|_| FsError::Io)?;
    let crc_entry = |lba: u32| -> FsResult<u32> {
        if lba >= CRC_ENTRIES_PER_BLOCK {
            return Err(FsError::Corrupt);
        }
        let off = (lba as usize) * 4;
        Ok(u32::from_le_bytes([
            crc0[off],
            crc0[off + 1],
            crc0[off + 2],
            crc0[off + 3],
        ]))
    };

    if crc_entry(SUPERBLOCK_LBA)? != crc32(snap_sb_block) {
        return Err(FsError::Corrupt);
    }

    let mut buf = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
    dev.read_block(slot + SNAPSHOT_BITMAP_OFFSET, &mut *buf)
        .map_err(|_| FsError::Io)?;
    if crc_entry(BITMAP_LBA)? != crc32(&*buf) {
        return Err(FsError::Corrupt);
    }

    let nt_slot = slot + layout.snapshot_node_table_offset();
    for i in 0..NODE_TABLE_BLOCKS {
        dev.read_block(nt_slot + i, &mut *buf).map_err(|_| FsError::Io)?;
        if crc_entry(layout.node_table_lba + i)? != crc32(&*buf) {
            return Err(FsError::Corrupt);
        }
    }
    Ok(())
}

/// Restore the snapshot slot on top of the live metadata. After
/// this the live FS exactly matches the state captured by `create`.
/// The snapshot slot stays populated — a subsequent restore is a
/// no-op idempotent re-apply.
pub fn restore<D: BlockDevice + ?Sized>(dev: &mut D) -> FsResult<()> {
    if dev.is_read_only() {
        return Err(FsError::ReadOnly);
    }
    // 1. Locate + verify the populated snapshot slot and all metadata CRCs
    //    before touching live state.
    let (layout, snap_sb_block) = locate_snapshot(&*dev)?;
    verify_snapshot_slot_crcs(&*dev, &layout, &snap_sb_block)?;
    let slot = layout.snapshot_lba;

    // 2. Persist a durable restore-in-progress marker in the live SB so a
    //    power loss mid-restore is refused on read-only mounts and resumed
    //    automatically on read-write mounts instead of exposing mixed epochs.
    let mut restoring_sb =
        unsafe { core::ptr::read_unaligned(snap_sb_block.as_ptr() as *const crate::format::Superblock) };
    restoring_sb.snapshot_present = crate::format::SNAPSHOT_RESTORING;
    restoring_sb.sb_crc32 = 0;
    restoring_sb.sb_crc32 = crate::fs::compute_sb_crc(&restoring_sb);
    let mut restoring_block = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
    let raw = unsafe {
        core::slice::from_raw_parts(
            (&restoring_sb as *const crate::format::Superblock) as *const u8,
            core::mem::size_of::<crate::format::Superblock>(),
        )
    };
    restoring_block[..raw.len()].copy_from_slice(raw);
    dev.write_block(SUPERBLOCK_LBA, &*restoring_block)
        .map_err(|_| FsError::Io)?;
    dev.flush().map_err(|_| FsError::Io)?;

    // 3. Clear any pending journal transaction so stale pre-restore ops can
    //    never replay on top of the restored metadata.
    crate::journal::clear_for_restore(dev, &layout)?;

    // 4. Copy each snapshot metadata block back to its live slot and flush.
    copy_blocks(dev, slot + SNAPSHOT_BITMAP_OFFSET, BITMAP_LBA, 1)?;
    copy_blocks(dev, slot + SNAPSHOT_CRC_OFFSET, CRC_TABLE_LBA, layout.crc_table_blocks)?;
    copy_blocks(
        dev,
        slot + layout.snapshot_node_table_offset(),
        layout.node_table_lba,
        NODE_TABLE_BLOCKS,
    )?;
    dev.flush().map_err(|_| FsError::Io)?;

    // 5. Restore the live SB last - the commit barrier carrying
    //    snapshot_present == SNAPSHOT_PRESENT_YES.
    dev.write_block(SUPERBLOCK_LBA, &*snap_sb_block)
        .map_err(|_| FsError::Io)?;
    dev.flush().map_err(|_| FsError::Io)?;
    Ok(())
}

/// Check the snapshot SB copy at `slot` and return its layout + raw
/// block. `Err(NotFound)` = no populated slot whose layout places it
/// exactly at `slot` (and, when `expect` is given, matching the live
/// layout field for field); `Err(Corrupt)` = right shape, bad CRC.
fn check_snapshot_sb<D: BlockDevice + ?Sized>(
    dev: &D,
    slot: u32,
    expect: Option<&DiskLayout>,
) -> FsResult<(DiskLayout, BlockBuf)> {
    let mut block = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
    dev.read_block(slot + SNAPSHOT_SB_OFFSET, &mut *block)
        .map_err(|_| FsError::Io)?;
    let snap_sb = unsafe { core::ptr::read_unaligned(block.as_ptr() as *const crate::format::Superblock) };
    let Some(layout) = crate::fs::validate_superblock_layout(&snap_sb, dev.block_count()) else {
        return Err(FsError::NotFound);
    };
    if layout.snapshot_lba != slot
        || expect.is_some_and(|live| *live != layout)
        || snap_sb.snapshot_present != crate::format::SNAPSHOT_PRESENT_YES
    {
        return Err(FsError::NotFound);
    }
    if snap_sb.sb_crc32 != crate::fs::compute_sb_crc(&snap_sb) {
        return Err(FsError::Corrupt);
    }
    Ok((layout, block))
}

/// Find the populated snapshot slot. The slot position depends on
/// the CRC-table length, so it is normally taken from the LIVE
/// superblock's validated layout and the snapshot SB copy must agree
/// with it exactly — a crafted slot can never steer restore writes
/// elsewhere. If the live SB itself is unusable (the case restore
/// exists to recover from), probe the at most MAX_CRC_TABLE_BLOCKS
/// candidate slot positions and accept only a snapshot SB that is
/// fully valid AND whose own layout places it at the probed LBA.
fn locate_snapshot<D: BlockDevice + ?Sized>(dev: &D) -> FsResult<(DiskLayout, BlockBuf)> {
    if let Ok((_, live)) = crate::fs::read_validated_superblock(dev) {
        return check_snapshot_sb(dev, live.snapshot_lba, Some(&live));
    }
    let mut saw_corrupt = false;
    let max_crc_blocks = dev
        .block_count()
        .min(MAX_TOTAL_BLOCKS)
        .div_ceil(CRC_ENTRIES_PER_BLOCK)
        .clamp(1, MAX_CRC_TABLE_BLOCKS);
    for crc_blocks in (1..=max_crc_blocks).rev() {
        let slot = CRC_TABLE_LBA + crc_blocks + NODE_TABLE_BLOCKS + JOURNAL_BLOCKS;
        if slot >= dev.block_count() {
            continue;
        }
        match check_snapshot_sb(dev, slot, None) {
            Ok(found) => return Ok(found),
            Err(FsError::Corrupt) => saw_corrupt = true,
            Err(FsError::NotFound) => {}
            Err(e) => return Err(e),
        }
    }
    Err(if saw_corrupt {
        FsError::Corrupt
    } else {
        FsError::NotFound
    })
}

/// Read the snapshot bitmap (only meaningful when SB
/// `snapshot_present == YES`). Returned bytes are LE-packed bits;
/// `bit set = block pinned by snapshot, allocator must skip`.
pub(crate) fn read_pinned_bitmap<D: BlockDevice + ?Sized>(dev: &D, layout: &DiskLayout) -> FsResult<BlockBuf> {
    let mut buf = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
    dev.read_block(layout.snapshot_lba + SNAPSHOT_BITMAP_OFFSET, &mut *buf)
        .map_err(|_| FsError::Io)?;
    Ok(buf)
}
