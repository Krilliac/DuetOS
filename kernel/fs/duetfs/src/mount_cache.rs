// Mount state kept between FFI calls.
//
// Every FFI call used to mount the volume from scratch: superblock, journal
// descriptor, bitmap and up to 32 CRC-table blocks, about 35 device reads
// before the first useful one. This module keeps the state one such mount
// validated, plus a few node-table and directory blocks, for the next call
// on the same medium.
//
// The one rule: the kept state equals what a fresh mount would read. So:
//   - `take` moves the state OUT of the slot for the length of a call and
//     `put` moves it back only after a clean finish. Every early return,
//     device error, bad block CRC, failed transaction and forgotten path
//     loses the state,
//     which costs the next call a normal mount and nothing else.
//   - One slot, for all volumes. Two handles that name the same medium
//     therefore never both have state: using one drops the other's.
//   - A device without an identity (`cache_id` 0: memory images) is never
//     kept.
//   - Format, fsck, snapshot create / restore and the raw journal calls run
//     without the state and leave the slot empty.
//   - Whatever writes another filesystem or a partition table over a block
//     device calls duetfs_forget_mounts, which empties the slot.
//   - The first write of a call that runs on kept state re-reads the
//     superblock and refuses if it changed (FfiDev::write_block), so a
//     volume something else formatted is not written with stale metadata.
//
// Locking: the slot is touched only by a holder of the metadata lock
// (meta_lock.rs); `take` and `put` ask for its guard. No I/O happens here.
// Memory: up to 132 KiB of bitmap and CRC table plus CACHED_BLOCKS * 4 KiB,
// on the kernel heap, until another medium replaces it.

use alloc::vec::Vec;
use core::cell::UnsafeCell;

use crate::alloc_bitmap::BitmapAllocator;
use crate::block_dev::BlockBuf;
use crate::crc_table::CrcTable;
use crate::format::{DiskLayout, Superblock, BLOCK_SIZE};
use crate::meta_lock::MetaLockGuard;

/// The node table (4 blocks) and a dozen directory blocks.
const CACHED_BLOCKS: usize = 16;

/// What a kept state belongs to. `block_count` and `read_only` are in it
/// because a mount validated against one size or mode says nothing about
/// another.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct MediumKey {
    pub(crate) cache_id: u64,
    pub(crate) block_count: u32,
    pub(crate) read_only: bool,
}

/// The parts of an `Fs` that `Fs::open` reads from the device.
pub(crate) struct Mount {
    pub(crate) sb: Superblock,
    pub(crate) layout: DiskLayout,
    pub(crate) bitmap: BitmapAllocator,
    pub(crate) crc_table: CrcTable,
    pub(crate) next_txn_id: u32,
    /// CRC of the raw superblock block this state was validated against.
    pub(crate) sb_block_crc: u32,
}

struct CachedBlock {
    lba: u32,
    last_use: u64,
    data: BlockBuf,
}

/// Copies of recently read blocks, written through. Readers still verify the
/// block CRC, exactly as for a device read.
pub(crate) struct BlockCache {
    entries: Vec<CachedBlock>,
    clock: u64,
}

impl BlockCache {
    pub(crate) const fn new() -> Self {
        Self {
            entries: Vec::new(),
            clock: 0,
        }
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }

    /// Copy block `lba` into `dst` if it is here.
    pub(crate) fn read(&mut self, lba: u32, dst: &mut [u8]) -> bool {
        if dst.len() != BLOCK_SIZE {
            return false;
        }
        self.clock += 1;
        let now = self.clock;
        let Some(e) = self.entries.iter_mut().find(|e| e.lba == lba) else {
            return false;
        };
        e.last_use = now;
        dst.copy_from_slice(&*e.data);
        true
    }

    /// Remember a block just read, in place of the least recently used one.
    /// Without memory for it the block is simply not remembered.
    pub(crate) fn insert(&mut self, lba: u32, src: &[u8]) {
        if src.len() != BLOCK_SIZE {
            return;
        }
        self.clock += 1;
        if self.entries.len() < CACHED_BLOCKS {
            if self.entries.try_reserve(1).is_err() {
                return;
            }
            let Ok(data) = BlockBuf::new_zeroed() else {
                return;
            };
            self.entries.push(CachedBlock { lba, last_use: 0, data });
        }
        let now = self.clock;
        // A block already here, or the entry just pushed (last_use 0), or
        // the oldest one.
        let slot = match self.entries.iter().position(|e| e.lba == lba) {
            Some(i) => i,
            None => match (0..self.entries.len()).min_by_key(|&i| self.entries[i].last_use) {
                Some(i) => i,
                None => return,
            },
        };
        let e = &mut self.entries[slot];
        e.lba = lba;
        e.last_use = now;
        e.data.copy_from_slice(src);
    }

    /// The device now holds `src` at `lba`: bring a copy up to date.
    pub(crate) fn wrote(&mut self, lba: u32, src: &[u8]) {
        if let Some(e) = self.entries.iter_mut().find(|e| e.lba == lba) {
            if src.len() == BLOCK_SIZE {
                e.data.copy_from_slice(src);
            }
        }
    }
}

/// Everything kept for one medium.
pub(crate) struct Kept {
    pub(crate) key: MediumKey,
    pub(crate) mount: Mount,
    pub(crate) blocks: BlockCache,
}

struct Slot {
    kept: Option<Kept>,
    /// Bumped by every `take`; see `put`.
    calls: u64,
}

struct LockedSlot(UnsafeCell<Slot>);

// SAFETY: `take`, `put` and `forget_all` are the only accesses and all need a
// `MetaLockGuard`, which one task holds at a time (early boot, before the
// scheduler exists, is a single thread on one CPU). None calls out while
// it holds the reference.
unsafe impl Sync for LockedSlot {}

static SLOT: LockedSlot = LockedSlot(UnsafeCell::new(Slot { kept: None, calls: 0 }));

/// Empty the slot. Returns the state if it belongs to `key` (any other state
/// is dropped) and the ticket the matching `put` needs.
pub(crate) fn take(_lock: &MetaLockGuard, key: MediumKey) -> (u64, Option<Kept>) {
    // SAFETY: see `LockedSlot`; the reference ends before this returns.
    let slot = unsafe { &mut *SLOT.0.get() };
    slot.calls += 1;
    (slot.calls, slot.kept.take().filter(|k| k.key == key))
}

/// Forget the state of every medium. A call further up this task's stack keeps
/// its state out of the slot too: its ticket no longer matches.
pub(crate) fn forget_all(_lock: &MetaLockGuard) {
    // SAFETY: see `LockedSlot`; the reference ends before this returns.
    let slot = unsafe { &mut *SLOT.0.get() };
    slot.calls += 1;
    slot.kept = None;
}

/// End the call that got `ticket`: store `kept`, or leave the slot empty for
/// `None`. If another call ran in between (the lock is re-entrant on one
/// task) neither state can be trusted to match the medium: both are dropped.
pub(crate) fn put(_lock: &MetaLockGuard, ticket: u64, kept: Option<Kept>) {
    // SAFETY: see `LockedSlot`; the reference ends before this returns.
    let slot = unsafe { &mut *SLOT.0.get() };
    slot.kept = if slot.calls == ticket { kept } else { None };
}
