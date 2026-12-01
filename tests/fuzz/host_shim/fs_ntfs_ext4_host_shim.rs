// Combined hosted test support shim for `duetos_ntfs` + `duetos_ext4`.
// Both crates are `#![no_std]` with no `#[panic_handler]`, so this single
// panic=abort staticlib supplies one aborting handler and re-exports both
// crates' C ABIs into one archive for `test_ntfs_ext4_hardening`.
//
// NOTE: this is Rust, not C++ — never run clang-format on it.

#![no_std]
#![crate_type = "staticlib"]

use core::panic::PanicInfo;

extern "C" {
    fn abort() -> !;
}

#[panic_handler]
fn host_panic(_info: &PanicInfo) -> ! {
    unsafe { abort() }
}

pub use duetos_ext4::*;
pub use duetos_ntfs::*;
