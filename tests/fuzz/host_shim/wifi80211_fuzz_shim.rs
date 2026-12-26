// Host fuzz support shim for the `duetos_wifi80211` Rust crate, used by
// fuzz_wlan. Same role as the other *_fuzz_shim.rs files: the crate is
// `#![no_std]` without a panic handler (the kernel provides one), so this
// panic=abort staticlib supplies an aborting one and re-exports the C ABI.
//
// NOTE: this is Rust, not C++: never run clang-format on it.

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

pub use duetos_wifi80211::*;
