// Host fuzz support shim: one panic=abort staticlib carrying the four
// firmware / boot-table crates fuzz_fwtables.cpp drives (a second staticlib
// would bring a second panic handler). Same role as exfat_fuzz_shim.rs: the
// crates are no_std and ship no panic handler, so a Rust-side panic aborts
// the process and libFuzzer records a crash.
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

pub use duetos_dmar::*;
pub use duetos_ivrs::*;
pub use duetos_multiboot2::*;
pub use duetos_smbios::*;
