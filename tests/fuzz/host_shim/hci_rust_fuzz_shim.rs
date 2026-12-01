// Host fuzz support shim for the `duetos_hci` Rust crate (`hci_rust`).
// Mirrors `tls_fuzz_shim.rs` / `usbhid_fuzz_shim.rs`: compiles the
// library crate with `-C panic=abort` so any Rust-side panic aborts
// the process and causes libFuzzer to record a crash artifact.
//
// NOTE: this is Rust, not C++ — never run clang-format on it.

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

pub use duetos_hci::*;
