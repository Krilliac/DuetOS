// BlockDevice abstraction.
//
// The DuetFS write path doesn't speak directly to a disk — it goes
// through this trait. v1 ships two impls:
//
//   - `MemoryBlockDevice` — borrows a kernel-owned mutable buffer
//     (no Rust allocations). Used by the boot self-test and any
//     in-Rust testing.
//   - `ExternBlockDevice` — wraps a kernel-side block-handle via
//     two extern "C" callbacks. The C++ adapter
//     (kernel/fs/duetfs_kernel_block_dev.cpp) builds one of these
//     from a `BlockDeviceRead/Write(handle, …)` pair.
//
// I/O is in whole BLOCK_SIZE (4 KiB) blocks: one per call, or a run of
// consecutive ones for file data. Sector-translation (when the underlying
// device's sector_size != BLOCK_SIZE) lives in the C++ adapter — Rust always
// sees 4 KiB blocks.

use alloc::vec::Vec;
use core::cell::Cell;
use core::ffi::c_void;
use core::ops::{Deref, DerefMut};

use crate::format::BLOCK_SIZE;

#[derive(Clone, Copy)]
pub enum BlockError {
    OutOfRange,
    Io,
    ReadOnly,
    NoMemory,
}

/// Most blocks one multi-block device call carries (64 KiB, the largest
/// command every storage backend takes). Mirrors kMaxRunBlocks in duetfs.h.
pub(crate) const MAX_RUN_BLOCKS: usize = 16;

pub type BlockResult<T> = Result<T, BlockError>;

/// Heap-backed 4 KiB block buffer allocated fallibly via `try_reserve_exact`.
/// Keeps deep debug/unoptimized kernel stack frames small while dereferencing
/// directly to `[u8; BLOCK_SIZE]` for on-disk encoders and decoders.
pub(crate) struct BlockBuf {
    inner: Vec<u8>,
}

impl BlockBuf {
    pub(crate) fn new_zeroed() -> BlockResult<Self> {
        let mut inner = Vec::new();
        inner.try_reserve_exact(BLOCK_SIZE).map_err(|_| BlockError::NoMemory)?;
        inner.resize(BLOCK_SIZE, 0);
        Ok(Self { inner })
    }

    pub(crate) fn as_array(&self) -> &[u8; BLOCK_SIZE] {
        self.inner.as_slice().try_into().expect("BlockBuf length invariant")
    }

    pub(crate) fn as_array_mut(&mut self) -> &mut [u8; BLOCK_SIZE] {
        self.inner.as_mut_slice().try_into().expect("BlockBuf length invariant")
    }
}

impl Deref for BlockBuf {
    type Target = [u8; BLOCK_SIZE];

    fn deref(&self) -> &Self::Target {
        self.as_array()
    }
}

impl DerefMut for BlockBuf {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_array_mut()
    }
}

/// Private copy of the blocks a file write is about to store. The caller's
/// buffer can change at any moment (page-cache writeback passes the live page
/// of a shared mapping), so the checksum and the device must both read this
/// copy, never the buffer. Consecutive blocks go out in one call.
pub(crate) struct WriteStage {
    buf: Vec<u8>,
    /// The gathered run: first LBA and blocks so far.
    lba: u32,
    len: usize,
}

impl WriteStage {
    /// Room for a write of `blocks` blocks: at most a full run, and a single
    /// block when there is no memory for that.
    pub(crate) fn new(blocks: usize) -> BlockResult<Self> {
        Self::with_blocks(blocks.clamp(1, MAX_RUN_BLOCKS)).or_else(|_| Self::with_blocks(1))
    }

    fn with_blocks(blocks: usize) -> BlockResult<Self> {
        #[cfg(test)]
        if blocks > 1 && STAGE_ONE_BLOCK.with(|v| v.get()) {
            return Err(BlockError::NoMemory);
        }
        let mut buf = Vec::new();
        buf.try_reserve_exact(blocks * BLOCK_SIZE)
            .map_err(|_| BlockError::NoMemory)?;
        buf.resize(blocks * BLOCK_SIZE, 0);
        Ok(Self { buf, lba: 0, len: 0 })
    }

    /// The buffer for block `lba`, to be filled whole (it holds old bytes).
    /// Writes out the run gathered so far first if `lba` does not continue it
    /// or the stage is full.
    pub(crate) fn next_block<D: BlockDevice + ?Sized>(
        &mut self,
        dev: &mut D,
        lba: u32,
    ) -> BlockResult<&mut [u8; BLOCK_SIZE]> {
        let full = self.len == self.buf.len() / BLOCK_SIZE;
        if full || self.lba.checked_add(self.len as u32) != Some(lba) {
            self.finish(dev)?;
            self.lba = lba;
        }
        let at = self.len * BLOCK_SIZE;
        self.len += 1;
        (&mut self.buf[at..at + BLOCK_SIZE])
            .try_into()
            .map_err(|_| BlockError::Io)
    }

    /// Write out what is gathered.
    pub(crate) fn finish<D: BlockDevice + ?Sized>(&mut self, dev: &mut D) -> BlockResult<()> {
        let len = core::mem::take(&mut self.len);
        if len == 0 {
            return Ok(());
        }
        dev.write_blocks(self.lba, &self.buf[..len * BLOCK_SIZE])
    }
}

// Hosted tests only: this thread's stages get no memory for more than a block.
#[cfg(test)]
std::thread_local! {
    pub(crate) static STAGE_ONE_BLOCK: Cell<bool> = const { Cell::new(false) };
}

pub trait BlockDevice {
    fn block_count(&self) -> u32;
    fn is_read_only(&self) -> bool;
    fn read_block(&self, lba: u32, dst: &mut [u8]) -> BlockResult<()>;
    fn write_block(&mut self, lba: u32, src: &[u8]) -> BlockResult<()>;
    /// Read the consecutive blocks from `lba` that fill `dst` (a multiple of
    /// BLOCK_SIZE). After an error the contents of `dst` are unspecified.
    fn read_blocks(&self, lba: u32, dst: &mut [u8]) -> BlockResult<()> {
        for (i, block) in run_lbas(lba, dst.len())?.zip(dst.chunks_exact_mut(BLOCK_SIZE)) {
            self.read_block(i, block)?;
        }
        Ok(())
    }
    /// Write `src` to the consecutive blocks from `lba`. Not atomic: after an
    /// error any of them may hold old or new contents.
    fn write_blocks(&mut self, lba: u32, src: &[u8]) -> BlockResult<()> {
        for (i, block) in run_lbas(lba, src.len())?.zip(src.chunks_exact(BLOCK_SIZE)) {
            self.write_block(i, block)?;
        }
        Ok(())
    }
    fn flush(&mut self) -> BlockResult<()> {
        Ok(())
    }
    /// A block this device handed out failed its checksum. A device that keeps
    /// copies must not serve them again: the medium itself may be fine.
    fn check_failed(&self) {}
}

/// The LBAs a run of `bytes` bytes from `lba` covers. OutOfRange for a partial
/// block or a run past the end of the LBA space.
pub(crate) fn run_lbas(lba: u32, bytes: usize) -> BlockResult<core::ops::Range<u32>> {
    if !bytes.is_multiple_of(BLOCK_SIZE) {
        return Err(BlockError::OutOfRange);
    }
    let count = u32::try_from(bytes / BLOCK_SIZE).map_err(|_| BlockError::OutOfRange)?;
    Ok(lba..lba.checked_add(count).ok_or(BlockError::OutOfRange)?)
}

/// In-memory backend over a borrowed byte buffer. The crate never
/// allocates; storage stays on the C++ side. Today the C++ adapter
/// goes through `ExternBlockDevice` even for memory-backed images,
/// so this impl is kept for future in-Rust testing scaffolds.
#[allow(dead_code)]
pub struct MemoryBlockDevice {
    bytes: *mut u8,
    len: usize,
    read_only: bool,
}

#[allow(dead_code)]
impl MemoryBlockDevice {
    /// SAFETY: `bytes[..len]` must remain valid and non-aliased for
    /// the lifetime of the returned device. `len` must be a multiple
    /// of `BLOCK_SIZE`.
    pub unsafe fn new(bytes: *mut u8, len: usize, read_only: bool) -> Self {
        Self { bytes, len, read_only }
    }
}

impl BlockDevice for MemoryBlockDevice {
    fn block_count(&self) -> u32 {
        (self.len / BLOCK_SIZE) as u32
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn read_block(&self, lba: u32, dst: &mut [u8]) -> BlockResult<()> {
        if dst.len() != BLOCK_SIZE {
            return Err(BlockError::Io);
        }
        let start = (lba as usize).checked_mul(BLOCK_SIZE).ok_or(BlockError::OutOfRange)?;
        let end = start.checked_add(BLOCK_SIZE).ok_or(BlockError::OutOfRange)?;
        if end > self.len {
            return Err(BlockError::OutOfRange);
        }
        unsafe {
            let src = core::slice::from_raw_parts(self.bytes.add(start), BLOCK_SIZE);
            dst.copy_from_slice(src);
        }
        Ok(())
    }

    fn write_block(&mut self, lba: u32, src: &[u8]) -> BlockResult<()> {
        if self.read_only {
            return Err(BlockError::ReadOnly);
        }
        if src.len() != BLOCK_SIZE {
            return Err(BlockError::Io);
        }
        let start = (lba as usize).checked_mul(BLOCK_SIZE).ok_or(BlockError::OutOfRange)?;
        let end = start.checked_add(BLOCK_SIZE).ok_or(BlockError::OutOfRange)?;
        if end > self.len {
            return Err(BlockError::OutOfRange);
        }
        unsafe {
            let dst = core::slice::from_raw_parts_mut(self.bytes.add(start), BLOCK_SIZE);
            dst.copy_from_slice(src);
        }
        Ok(())
    }
}

/// Kernel-handle backend. Wraps two extern "C" callbacks that the
/// C++ side fills with `BlockDeviceRead` / `BlockDeviceWrite`. The
/// crate calls through; sector translation is the adapter's
/// responsibility.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ExternBlockDeviceOps {
    pub read: Option<unsafe extern "C" fn(cookie: *mut c_void, lba: u32, dst: *mut u8) -> i32>,
    pub write: Option<unsafe extern "C" fn(cookie: *mut c_void, lba: u32, src: *const u8) -> i32>,
    pub flush: Option<unsafe extern "C" fn(cookie: *mut c_void) -> i32>,
    pub read_many: Option<unsafe extern "C" fn(cookie: *mut c_void, lba: u32, count: u32, dst: *mut u8) -> i32>,
    pub write_many: Option<unsafe extern "C" fn(cookie: *mut c_void, lba: u32, count: u32, src: *const u8) -> i32>,
}

pub struct ExternBlockDevice {
    pub cookie: *mut c_void,
    pub block_count: u32,
    pub ops: ExternBlockDeviceOps,
    pub read_only: bool,
    /// Set once the device refused a multi-block call: move single blocks for
    /// the rest of this FFI call instead of offering every run again.
    pub single_only: Cell<bool>,
}

impl BlockDevice for ExternBlockDevice {
    fn block_count(&self) -> u32 {
        self.block_count
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn read_block(&self, lba: u32, dst: &mut [u8]) -> BlockResult<()> {
        if dst.len() != BLOCK_SIZE || lba >= self.block_count {
            return Err(BlockError::OutOfRange);
        }
        let f = self.ops.read.ok_or(BlockError::Io)?;
        let rc = unsafe { f(self.cookie, lba, dst.as_mut_ptr()) };
        if rc != 0 {
            Err(BlockError::Io)
        } else {
            Ok(())
        }
    }

    fn write_block(&mut self, lba: u32, src: &[u8]) -> BlockResult<()> {
        if self.read_only {
            return Err(BlockError::ReadOnly);
        }
        if src.len() != BLOCK_SIZE || lba >= self.block_count {
            return Err(BlockError::OutOfRange);
        }
        let f = self.ops.write.ok_or(BlockError::ReadOnly)?;
        let rc = unsafe { f(self.cookie, lba, src.as_ptr()) };
        if rc != 0 {
            Err(BlockError::Io)
        } else {
            Ok(())
        }
    }

    fn read_blocks(&self, lba: u32, dst: &mut [u8]) -> BlockResult<()> {
        if run_lbas(lba, dst.len())?.end > self.block_count {
            return Err(BlockError::OutOfRange);
        }
        let mut at = lba;
        for run in dst.chunks_mut(MAX_RUN_BLOCKS * BLOCK_SIZE) {
            let count = (run.len() / BLOCK_SIZE) as u32;
            let many = self.ops.read_many.filter(|_| count > 1 && !self.single_only.get());
            // SAFETY: `run` is `count` whole blocks and in range; the callback
            // writes exactly those bytes.
            let moved = many.is_some_and(|f| unsafe { f(self.cookie, at, count, run.as_mut_ptr()) } == 0);
            if !moved {
                // No such callback, too large for this controller, or a bad
                // block somewhere in the run: single blocks tell which.
                self.single_only.set(self.single_only.get() || many.is_some());
                for (i, block) in (at..).zip(run.chunks_exact_mut(BLOCK_SIZE)) {
                    self.read_block(i, block)?;
                }
            }
            at += count;
        }
        Ok(())
    }

    fn write_blocks(&mut self, lba: u32, src: &[u8]) -> BlockResult<()> {
        if self.read_only {
            return Err(BlockError::ReadOnly);
        }
        if run_lbas(lba, src.len())?.end > self.block_count {
            return Err(BlockError::OutOfRange);
        }
        let mut at = lba;
        for run in src.chunks(MAX_RUN_BLOCKS * BLOCK_SIZE) {
            let count = (run.len() / BLOCK_SIZE) as u32;
            let many = self.ops.write_many.filter(|_| count > 1 && !self.single_only.get());
            // SAFETY: as in read_blocks; the callback only reads `run`.
            let moved = many.is_some_and(|f| unsafe { f(self.cookie, at, count, run.as_ptr()) } == 0);
            if !moved {
                self.single_only.set(self.single_only.get() || many.is_some());
                for (i, block) in (at..).zip(run.chunks_exact(BLOCK_SIZE)) {
                    self.write_block(i, block)?;
                }
            }
            at += count;
        }
        Ok(())
    }

    fn flush(&mut self) -> BlockResult<()> {
        if self.read_only {
            return Err(BlockError::ReadOnly);
        }
        let f = self.ops.flush.ok_or(BlockError::Io)?;
        let rc = unsafe { f(self.cookie) };
        if rc != 0 {
            Err(BlockError::Io)
        } else {
            Ok(())
        }
    }
}
