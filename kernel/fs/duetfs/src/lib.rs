// DuetFS — DuetOS native filesystem.
//
// First Rust subsystem to land in the kernel tree. Clean-room
// rewrite inspired by RedoxFS — see Cargo.toml for the lineage note.
//
// v1 surface:
//   - mkfs (format an empty image)
//   - lookup_path / read_at / write_at
//   - create_file / create_dir
//   - unlink (file or empty dir)
//   - truncate (grow + shrink files)
//   - free-block bitmap (real allocation, not bump-only)
//   - single contiguous extent per file/dir + auto-grow on write
//
// The C++ kernel side talks to this crate exclusively through the
// C FFI declared in include/duetfs.h. No `unsafe` outside the FFI
// wall (block_dev.rs's pointer-borrowing impls are FFI-adjacent
// and live behind the `unsafe fn` constructors).

// Hosted unit tests (`tools/dev/cargo-host-test.sh duetfs`) build the
// crate against std so the libtest harness links; kernel builds
// (x86_64-unknown-none) stay `no_std` exactly as before.
#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

mod alloc_bitmap;
mod block_dev;
mod compress;
mod crc32;
mod crc_table;
mod crypto;
mod format;
mod fs;
mod fsck;
mod journal;
#[cfg(not(test))]
mod kheap_alloc;
mod meta_lock;
mod mkfs;
mod mount_cache;
mod ops;
mod ops_dir;
mod path;
mod snapshot;
mod xattr;

#[cfg(test)]
mod cow_tests;
#[cfg(test)]
mod crash_order_tests;
#[cfg(test)]
mod dirent_tests;
#[cfg(test)]
mod dp_s22_tests;
#[cfg(test)]
mod ffi_concurrency_tests;
#[cfg(test)]
mod indirect_tests;
#[cfg(test)]
mod layout_tests;
#[cfg(test)]
mod mode_tests;
#[cfg(test)]
mod mount_cache_tests;
#[cfg(test)]
mod multiblock_tests;
#[cfg(test)]
mod test_support;

pub mod ffi;
