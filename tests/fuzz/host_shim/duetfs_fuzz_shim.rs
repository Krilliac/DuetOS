// Host fuzz support shim for the `duetfs` Rust crate. Same role as
// exfat_fuzz_shim.rs: the crate is `#![no_std]` without a panic handler, so
// this panic=abort staticlib wrapper supplies an aborting one and keeps the
// `#[no_mangle]` C ABI in the archive the C++ harness links. The crate brings
// its own global allocator (kheap_alloc.rs), which calls duetos_rust_alloc /
// duetos_rust_free in fuzz_duetfs.cpp.
//
// NOTE: this is Rust, not C++ - never run clang-format on it.

#![no_std]
#![crate_type = "staticlib"]

use core::panic::PanicInfo;

extern "C" {
    fn abort() -> !;
}

#[panic_handler]
fn fuzz_panic(_info: &PanicInfo) -> ! {
    unsafe { abort() }
}

pub use duetfs::ffi::*;
