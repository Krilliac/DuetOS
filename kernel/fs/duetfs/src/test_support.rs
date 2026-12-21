// Hosted-test scaffolding shared by the crate's #[cfg(test)] modules.

use alloc::vec::Vec;

use crate::block_dev::{BlockDevice, BlockError};
use crate::format::BLOCK_SIZE;

/// Heap-backed in-memory block device. Blocks live in one heap
/// `Vec`, so even a multi-MiB test image never touches the stack.
pub(crate) struct VecBlockDev {
    pub(crate) blocks: Vec<[u8; BLOCK_SIZE]>,
    pub(crate) read_only: bool,
}

impl VecBlockDev {
    pub(crate) fn new(count: usize) -> Self {
        Self {
            blocks: alloc::vec![[0u8; BLOCK_SIZE]; count],
            read_only: false,
        }
    }
}

impl BlockDevice for VecBlockDev {
    fn block_count(&self) -> u32 {
        self.blocks.len() as u32
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn read_block(&self, lba: u32, dst: &mut [u8]) -> Result<(), BlockError> {
        let idx = lba as usize;
        if idx >= self.blocks.len() || dst.len() != BLOCK_SIZE {
            return Err(BlockError::OutOfRange);
        }
        dst.copy_from_slice(&self.blocks[idx]);
        Ok(())
    }

    fn write_block(&mut self, lba: u32, src: &[u8]) -> Result<(), BlockError> {
        if self.read_only {
            return Err(BlockError::ReadOnly);
        }
        let idx = lba as usize;
        if idx >= self.blocks.len() || src.len() != BLOCK_SIZE {
            return Err(BlockError::OutOfRange);
        }
        self.blocks[idx].copy_from_slice(src);
        Ok(())
    }
}

pub(crate) unsafe extern "C" fn noop_flush(_cookie: *mut core::ffi::c_void) -> i32 {
    0
}
